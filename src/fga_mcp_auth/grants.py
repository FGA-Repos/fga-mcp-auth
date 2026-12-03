"""Token-endpoint grant handlers, and the seam a future grant slots into.

The SDK owns the `/token` route and calls provider protocol methods per grant
type, so there is no dispatch table in the request path today. This module
exists anyway: grant logic lives here as free functions over an explicit
`GrantContext` (no provider internals), and the provider methods are two-line
delegates.

That is the Enterprise Managed Auth door. When Anthropic's jwt-bearer grant
(`urn:ietf:params:oauth:grant-type:jwt-bearer`) becomes available, it lands as
`grants_jwt_bearer.py`, one GRANT_HANDLERS entry, and a mount that routes that
grant_type to it — with nothing in this file changing.

The mount is the part with a trap in it, so it is written down here rather than
rediscovered later. `mcp.custom_route("/token")` does NOT work: both SDK lines
append custom routes AFTER the SDK's own auth routes, and Starlette matches
first-route-wins, so the SDK's `/token` permanently shadows a custom one.
Verified on mcp 1.29.1 (`create_auth_routes` at fastmcp/server.py:881,
`routes.extend(self._custom_starlette_routes)` at :950) and on mcp 2.1.0
(mcpserver/server.py:1192 and :1259); pinned by
`test_a_custom_token_route_cannot_shadow_the_sdk_one` in both wiring suites, so
an upstream reordering shows up as a failing test rather than a stale comment.
Two mounts that do work, both outside this module:

  * ASGI middleware wrapped around the built app, peeking `grant_type` on
    POST /token and handling jwt-bearer itself; or
  * reordering `app.routes` after `streamable_http_app()` so ours precedes the
    SDK's.

Either way the SDK's handler also rejects a grant_type absent from the
registered client's `grant_types` (token.py:121), so a DCR client would have to
carry the jwt-bearer URN before the SDK path could ever be reached.

Deliberately NOT implemented now: it is waitlist-gated. Only the seam ships.

RFC 8707 `resource` is already carried through pending state and auth codes, so
no DCR assumption is baked into the token shape either.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, NoReturn

from mcp.server.auth.provider import TokenError
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from .constants import ACCESS_TTL, MAX_SESSION_TTL, REFRESH_TTL
from .settings import Settings
from .tokens import InvalidTokenFormat, user_from_claims
from .user_status import OktaUserStatus

logger = logging.getLogger(__name__)


@dataclass
class GrantContext:
    """Everything a grant handler needs, and nothing about who called it."""

    settings: Settings
    mint: Callable[..., str]
    now: Callable[[], int] = lambda: int(time.time())
    # Refresh-time Okta status check, or None when it is not configured (neither
    # OKTA_ADMIN_TOKEN nor the service app). None is the v1.0.0 path: no Okta
    # call, and the refresh horizon never moves.
    user_status: OktaUserStatus | None = None


async def authorization_code_grant(
    ctx: GrantContext,
    client: OAuthClientInformationFull,
    scopes: list[str],
    identity: dict[str, Any] | None,
) -> OAuthToken:
    """Auth code -> access + refresh.

    `identity` is the verified Okta identity recorded when the code was minted.
    None means the code exists but has no identity attached: fail closed.
    Defaulting to {} here would mint a fully-valid token for an anonymous
    session with full access, which is worse than an error. No path reaches it
    today; the failure mode is what matters.
    """
    if identity is None:
        logger.error("Auth code had no associated identity; refusing to issue a token")
        raise TokenError("invalid_grant", "Authorization code is not associated with a user.")

    logger.info(
        "Issued tokens",
        extra={
            "client_id": client.client_id,
            "user": identity.get("email", "?"),
            "server": ctx.settings.audience,
            "event_category": "auth.token.issued",
        },
    )
    # The interactive login just happened, so this is where a session starts.
    # It rides in the refresh token as `auth_time` and every refresh copies it
    # forward unchanged; MAX_SESSION_TTL is counted from it.
    now = ctx.now()
    return OAuthToken(
        access_token=ctx.mint("access", client.client_id, scopes, identity, ACCESS_TTL, now=now),
        token_type="Bearer",
        expires_in=ACCESS_TTL,
        refresh_token=ctx.mint(
            "refresh", client.client_id, scopes, identity, REFRESH_TTL, now=now, session_start=now
        ),
    )


def session_start_from(claims: dict[str, Any], now: int) -> int | None:
    """The refresh token's `auth_time`, or None if it cannot be trusted.

    None covers two cases the caller treats identically — the session is taken
    to start NOW, which puts the ceiling at most MAX_SESSION_TTL from now:

      * absent: a refresh token minted before v1.5. Its real login was at most
        REFRESH_TTL ago, so starting the clock at its first v1.5 refresh can
        stretch that one session to MAX_SESSION_TTL + REFRESH_TTL after the
        actual login, once. Accepted (it is the approved design) and
        self-limiting: the re-minted token carries the claim from then on.
      * nonsensical: not an int (bool is excluded, it is an int subclass), not
        positive, in the future, or later than the token's own `iat`. Nothing we
        mint produces these, so one means a bug or someone holding the signing
        key. It is never honored as given: a far-past value would only end the
        session early, but a future one would push the ceiling out without
        limit.

    Treating nonsense as absent rather than rejecting the refresh keeps a
    hypothetical minting bug from logging the fleet out, and is still bounded:
    the ceiling can never land more than MAX_SESSION_TTL past the refresh that
    observed it, and the re-minted token carries a sane value thereafter.
    """
    raw = claims.get("auth_time")
    iat = claims.get("iat")
    if (
        isinstance(raw, int)
        and not isinstance(raw, bool)
        and 0 < raw <= now
        and (not isinstance(iat, int) or raw <= iat)
    ):
        return raw
    return None


async def refresh_token_grant(
    ctx: GrantContext,
    client: OAuthClientInformationFull,
    verify: Callable[[str], dict[str, Any] | None],
    refresh_token: str,
    scopes: list[str],
) -> OAuthToken:
    """Refresh -> a new pair. The expiry moves only when Okta vouches for the user.

    THE RULE (v1.5). A refresh re-mints from the token's own claims, so the only
    thing that can safely make a session longer is fresh evidence that its owner
    still has an account. So:

      * The user-status check is configured AND Okta positively confirmed the
        account for this refresh (`verdict.confirmed`: a live status in
        OKTA_LOGIN_STATUSES, or the allow cache that only such an answer
        fills): the new expiry is now + REFRESH_TTL, capped at the session's
        absolute ceiling, `auth_time` + MAX_SESSION_TTL. It never moves
        backwards except through that ceiling. Once the ceiling is reached the
        refresh is `invalid_grant`, like an expired token, and the user logs in
        again.
      * Anything else — check not configured, or a fail-open allow
        ("unavailable", "unchecked") — is the pre-v1.5 behavior exactly: the
        ORIGINAL horizon, hard, no floor.

    Why that is safe where v1.0-v1.4 refused to slide: back then a sliding
    expiry would have let a deactivated account renew itself forever, because
    nothing asked Okta. Now the bound on how long a session lives is Okta's
    answer itself. A deactivated account is refused at its next refresh (<=1h
    tail, plus the status cache). When Okta cannot be asked, nothing extends, so
    the tail is REFRESH_TTL counted from the last refresh Okta DID confirm. And
    MAX_SESSION_TTL caps everything regardless — including what the status
    check cannot see, such as an OKTA_ALLOWED_GROUPS change since login.

    Both failure modes of `verify` are fatal here, for the same reason as in
    authorization_code_grant: no claims means no identity, and minting from an
    empty claim set would hand out a valid 1h access token for an anonymous
    session — an expired refresh token laundered into a permanent session, and
    the end of the offboarding guarantee this docstring makes.

    The non-extending horizon is HARD, with no floor under it. An earlier version
    took `max(60, exp - now)`, which looks like a harmless "don't mint a useless
    token" guard and is actually the laundering bug itself: in the last minute
    of a refresh token's life the floor makes the new `exp` LATER than the old
    one, so a loop refreshing every ~55s walks the expiry forward forever and
    REFRESH_TTL stops bounding anything. A refresh at second 59 still yields a
    1-second refresh token, and one at second 60 yields `invalid_grant`.

    The sliding rule must not reintroduce that bug by the back door, and the
    shape of the code is what prevents it: the ONLY branch that computes a later
    `exp` is gated on `verdict.confirmed`, and every fail-open verdict is
    unconfirmed by construction. So a loop refreshing every few seconds during an
    Okta outage re-mints the identical `exp` on every hop (pinned by
    TestFailOpenNeverExtends). A loop during a cached allow DOES move the expiry
    — to now + REFRESH_TTL, which is where one confirmed refresh would put it
    anyway; looping buys nothing a single refresh does not.
    """
    try:
        claims = verify(refresh_token)
    except InvalidTokenFormat as exc:
        # RFC-compliant: claude.ai renders invalid_grant as an inline Connect
        # card and retries the tool call, so a token-format change costs one
        # click rather than a 500 and a lost conversation.
        raise TokenError("invalid_grant", "Token format not recognized; re-authenticate.") from exc

    if claims is None:
        # Reachable: the SDK checks expiry against the snapshot taken by
        # load_refresh_token, and the token can cross its `exp` between that
        # check and this re-verification.
        logger.info(
            "Refresh token failed verification at exchange; refusing to re-mint",
            extra={
                "client_id": client.client_id,
                "server": ctx.settings.audience,
                "event_category": "auth.refresh.rejected",
            },
        )
        raise TokenError("invalid_grant", "Refresh token is not valid; re-authenticate.")

    user = user_from_claims(claims)
    now = ctx.now()
    exp = int(claims.get("exp", 0))
    if exp - now <= 0:
        _refuse_expired(ctx, client, "Refresh token reached its horizon; refusing to re-mint")

    session_start = session_start_from(claims, now)
    if session_start is None:
        if "auth_time" in claims:
            logger.warning(
                "Refresh token carries a nonsensical auth_time; treating its session as "
                "starting now",
                extra={
                    "client_id": client.client_id,
                    "user": user.get("email", ""),
                    # Bounded repr: signed by us, but not ours to trust as a
                    # log-safe string.
                    "auth_time": repr(claims["auth_time"])[:40],
                    "server": ctx.settings.audience,
                    "event_category": "auth.refresh.bad_session_start",
                },
            )
        # Pre-v1.5 token (or an untrustworthy claim): the session starts at this
        # refresh, and the re-minted token says so from now on.
        session_start = now

    # Deliberately AFTER the horizon check: a token that is already dead does not
    # need Okta's opinion, and this is a network call inside a token exchange
    # claude.ai is waiting on. Inert unless the status check is configured.
    confirmed = False
    if ctx.user_status is not None:
        verdict = await ctx.user_status.check(user.get("email", ""))
        if not verdict.allow:
            logger.info(
                "Okta account is no longer active; refusing to re-mint",
                extra={
                    "client_id": client.client_id,
                    "user": user.get("email", ""),
                    "okta_status": verdict.status,
                    "server": ctx.settings.audience,
                    "event_category": "auth.refresh.user_inactive",
                },
            )
            # Same error and the same sentence as a refresh token that fails
            # verification — NOT the expired-token sentence above, which names
            # the reason. claude.ai renders invalid_grant as an inline Connect card
            # and retries, so a deactivated user is sent to Okta and refused
            # there, by the system that actually knows why. Saying "your account
            # is deactivated" here would answer a question about an Okta account
            # for whoever is holding the token, which is not always its owner.
            raise TokenError("invalid_grant", "Refresh token is not valid; re-authenticate.")
        # `is True`, not truthiness: this is the one bit that extends a session,
        # so only the explicit value StatusVerdict sets for an Okta answer counts.
        confirmed = verdict.confirmed is True

    new_exp = exp
    if confirmed:
        ceiling = session_start + MAX_SESSION_TTL
        # Never earlier than the current horizon, except through the ceiling.
        new_exp = min(max(exp, now + REFRESH_TTL), ceiling)
        if new_exp - now <= 0:
            _refuse_expired(
                ctx, client, "Session reached MAX_SESSION_TTL; refusing to re-mint", ceiling=True
            )
        if new_exp > exp:
            logger.info(
                "Extended session on an Okta-confirmed refresh",
                extra={
                    "client_id": client.client_id,
                    "user": user.get("email", ""),
                    "extended_by": new_exp - exp,
                    "session_ceiling": ceiling,
                    "server": ctx.settings.audience,
                    "event_category": "auth.refresh.extended",
                },
            )

    # `now` is threaded into the mint so that, on the non-extending path, the
    # new `exp` is the OLD `exp` to the second. Recomputing the clock inside
    # mint() would let each hop drift the horizon outward by up to a second,
    # which over a long refresh loop is the same slide in slow motion.
    #
    # The access token is capped by the same horizon: a full 1h token minted off
    # a refresh token with a minute left would outlive the tail it derives from.
    remaining = new_exp - now
    access_ttl = min(ACCESS_TTL, remaining)
    return OAuthToken(
        access_token=ctx.mint("access", client.client_id, scopes, user, access_ttl, now=now),
        token_type="Bearer",
        expires_in=access_ttl,
        refresh_token=ctx.mint(
            "refresh",
            client.client_id,
            scopes,
            user,
            remaining,
            now=now,
            session_start=session_start,
        ),
    )


def _refuse_expired(
    ctx: GrantContext, client: OAuthClientInformationFull, message: str, *, ceiling: bool = False
) -> NoReturn:
    """The expired-token answer, for both the horizon and the session ceiling.

    The same error and sentence for both on purpose: to the user they are the
    same event (log in again), and claude.ai renders either as a Connect card.
    The log category is what tells them apart.
    """
    logger.info(
        message,
        extra={
            "client_id": client.client_id,
            "server": ctx.settings.audience,
            "event_category": "auth.refresh.session_ceiling" if ceiling else "auth.refresh.expired",
        },
    )
    raise TokenError("invalid_grant", "Refresh token has expired; re-authenticate.")


GRANT_HANDLERS: dict[str, Callable[..., Any]] = {
    "authorization_code": authorization_code_grant,
    "refresh_token": refresh_token_grant,
    # EMA v-next: "urn:ietf:params:oauth:grant-type:jwt-bearer": jwt_bearer.grant
}
