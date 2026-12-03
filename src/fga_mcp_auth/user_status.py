"""Refresh-time Okta user-status check: the offboarding tail, shortened.

Our refresh tokens are stateless HS256 JWTs that re-mint from their own claims
(see grants.refresh_token_grant), so nothing that happens in Okta afterwards
reaches them. Deactivate a staff member and their sessions on every FGA MCP
server keep working until each refresh token crosses its `exp` — up to 7 days,
which is what README v1.0.0 called "`REFRESH_TTL` *is* the offboarding tail".

This module closes that gap at the one place a session can be extended. Once per
refresh, behind a 5-minute per-email cache, we ask Okta's Users API whether the
human still has an account they could log in with. A deactivated user's next
refresh is `invalid_grant`, so the tail becomes one access-token lifetime (<=1h)
plus at most the cache window, instead of a week.

## Why this needs opting into

The Users API needs an SSWS admin token, which is a credential the OIDC login
leg does not have and which has to be added to seven DO app environments. So it
is OPT-IN: no OKTA_ADMIN_TOKEN, no checker, v1.0.0 behavior exactly, with the
state announced at boot rather than inferred from an env var nobody remembers
setting.

Mint that token from a **read-only** Okta admin account. An SSWS token inherits
the permissions of whoever created it, so a Super Admin token sitting in seven
app environments is a fleet-wide write credential solving a read problem. The
only requests this package ever makes are `GET /api/v1/users/{login}` and, once
per process, the `GET /api/v1/users/me` canary described below.

## Two ways to authenticate (v1.4)

`OKTA_SERVICE_CLIENT_ID` + `OKTA_SERVICE_PRIVATE_KEY` name an Okta API-services
app (client credentials, `private_key_jwt`) granted only `okta.users.read` and
the Read-Only Administrator role. That is the preferred credential: it is not a
person, so it needs no licensed read-only admin seat, and it cannot write even
if it leaks. `OKTA_ADMIN_TOKEN` (SSWS) still works and is used when the service
app is not configured. The canary differs: `/users/me` has no meaning for an
app token, so the service app proves itself with `GET /api/v1/users?limit=1`.

## Why there is a canary

Setting OKTA_ADMIN_TOKEN is what turns the check on, but it is not what makes it
work. A revoked, rotated, mistyped or under-scoped SSWS token produces 401/403 on
every lookup, and because this check fails open, every one of those is a WARNING
and an allowed refresh — the check is dead while the boot log claims it is on,
which is the worst of both: no offboarding tail shortened, and nobody looking.

So the first time the checker is actually used it asks Okta one question about
itself (`GET /api/v1/users/me`, which an API token answers for the account that
minted it). 401/403 is a definitive "this token is not going to work", and it is
logged at ERROR saying the check is effectively OFF. Anything else transport-y is
indeterminate and warns. Only a 200 earns the confident "ENABLED" line, which is
therefore a statement about Okta rather than about the environment.

## Why it fails OPEN

Every failure mode that is OURS rather than the user's — a timeout, a transport
error, a 429, a 5xx, a revoked SSWS token — allows the refresh and logs loudly.
This check runs on the refresh of every session on every server, so a policy of
denying on error turns a few minutes of Okta admin-API trouble into a fleet-wide
lockout of all staff, caused entirely by the safety feature. The <=7d REFRESH_TTL
horizon still sits underneath as the backstop, and that is precisely what makes
failing open affordable: a fail-open verdict is not `confirmed`, so it never
extends a session (v1.5, see grants.refresh_token_grant). The worst case of a
failing check is therefore 7 days from the last time Okta DID vouch for the
account — the v1.0.0 bound, counted from a later starting point.

Note what is NOT a failure mode of ours: HTTP 404. A user Okta has never heard of
(or has deleted, which is where DEPROVISIONED accounts eventually go) cannot log
in, so their session cannot be renewed either.

## Why not Okta's own refresh token

The clean version of this would exchange Okta's refresh token on each of ours and
let Okta decide. Our tokens are signed but NOT encrypted, so anything embedded in
one is handed to the client — an Okta credential included. Hence an admin-API
question about the email claim instead.
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

import httpx
import jwt

from .constants import (
    OKTA_LOGIN_STATUSES,
    USER_STATUS_BOOT_TIMEOUT,
    USER_STATUS_CACHE_TTL,
    USER_STATUS_TIMEOUT,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class StatusVerdict:
    """`allow` is the decision; `status` is only ever for the log line.

    Two fields rather than a bare bool because the caller has to record WHY it
    refused a refresh — "SUSPENDED" and "NOT_FOUND" are different offboarding
    stories — and because "allowed because Okta was unreachable" must be
    distinguishable from "allowed because the account is ACTIVE" after the fact.

    `confirmed` (v1.5) is that distinction made explicit for code: True only
    when Okta itself said the account can log in, either just now or within the
    allow cache. It is what licenses a refresh to extend the session, so it is
    False on every fail-open path ("unavailable", "unchecked") and on every
    denial. A separate field rather than callers comparing `status` strings,
    because a new fail-open path added here later must not be able to extend
    sessions by picking a status string nobody thought to exclude.
    """

    allow: bool
    status: str
    confirmed: bool = False


def admin_base(issuer: str) -> str:
    """The Okta ORG host, which is not always OKTA_ISSUER.

    The issuer may point at a custom authorization server
    (`https://example.okta.com/oauth2/default`) — FGA is on the org AS today, but
    licensing API Access Management later is supposed to be a change to
    OKTA_ISSUER and nothing else (see settings.OktaConfig.discovery_url). The
    Users API lives at the org root either way, so keep scheme + host and drop
    the path.
    """
    parts = urlsplit(issuer)
    return f"{parts.scheme}://{parts.netloc}"


SERVICE_KEY_ALGORITHMS = frozenset({"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"})


class OktaCredentialError(Exception):
    """The Okta credential could not produce an Authorization header.

    `definitive` separates "Okta said no to this credential" (a bad key, a
    deleted or deactivated app, a missing scope grant — nothing will fix it but
    an operator) from "Okta could not be asked right now" (timeout, 5xx, 429).
    The checker fails open on both; only the first is worth an ERROR.
    """

    def __init__(self, reason: str, *, definitive: bool) -> None:
        super().__init__(reason)
        self.reason = reason
        self.definitive = definitive


def load_service_key(private_key: str) -> jwt.PyJWK:
    """Parse OKTA_SERVICE_PRIVATE_KEY (a private JWK as JSON). Raises ValueError.

    One exception type for every way this can be wrong — not JSON, not a JWK,
    a PUBLIC JWK pasted by mistake — so the provider has a single thing to
    catch at boot, and so no parser message that might echo key material is
    propagated.
    """
    try:
        data = json.loads(private_key)
        key = jwt.PyJWK(data)
    except Exception as exc:  # noqa: BLE001 - json, jwt and cryptography all raise their own
        raise ValueError(f"not a usable JWK ({type(exc).__name__})") from None
    if not isinstance(data, dict) or "d" not in data:
        raise ValueError("the JWK has no private component; paste the PRIVATE key")
    if key.algorithm_name not in SERVICE_KEY_ALGORITHMS:
        # Okta accepts RS* and ES* for private_key_jwt. An `oct` key with a
        # stray "d", or a PS256 key, would load and then be refused forever.
        raise ValueError(f"unsupported key algorithm {key.algorithm_name!r}")
    try:
        # Sign once, now. A key that parses but cannot sign (a non-string
        # `kid`, a malformed private component) would otherwise raise on every
        # refresh instead of once at boot.
        headers = {"kid": key.key_id} if key.key_id else None
        jwt.encode({"probe": 1}, key.key, algorithm=key.algorithm_name, headers=headers)
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"the JWK cannot sign ({type(exc).__name__})") from None
    return key


class OktaServiceAppAuth:
    """Bearer tokens from an Okta API-services app (client credentials).

    The alternative to an SSWS token, and the better one: an SSWS token is a
    person (it inherits its creator's admin role, so a read-only one costs a
    licensed read-only admin user), while a service app is an app — no seat, one
    granted scope (`okta.users.read`), and a key that can be rotated without
    anyone logging in. Okta only issues org-scoped tokens to a client that
    authenticates with `private_key_jwt`, hence the signed assertion.

    Tokens are fixed at one hour and there is no refresh token: when one is
    about to lapse, sign a new assertion and ask again.
    """

    scope = "okta.users.read"
    # Re-mint this long before Okta's expiry, so a token is never presented in
    # its last seconds and rejected mid-flight.
    _SKEW = 60
    _ASSERTION_TTL = 300  # Okta's ceiling is one hour; minutes is all a POST needs

    def __init__(
        self, *, base: str, client_id: str, key: jwt.PyJWK, http: httpx.AsyncClient
    ) -> None:
        self._token_url = f"{base}/oauth2/v1/token"
        self._client_id = client_id
        self._key = key
        self._http = http
        self._token: str | None = None
        self._expires_at = 0.0  # monotonic

    def invalidate(self) -> None:
        """Forget the cached token: Okta just answered 401 to it."""
        self._token = None

    def _assertion(self) -> str:
        now = int(time.time())
        claims = {
            "iss": self._client_id,
            "sub": self._client_id,
            "aud": self._token_url,
            "iat": now,
            "exp": now + self._ASSERTION_TTL,
            "jti": str(uuid.uuid4()),
        }
        headers = {"kid": self._key.key_id} if self._key.key_id else None
        return jwt.encode(
            claims, self._key.key, algorithm=self._key.algorithm_name, headers=headers
        )

    async def headers(self, *, timeout: float | None = None) -> dict[str, str]:
        """The Authorization header for one admin-API call. Raises OktaCredentialError.

        shortcut: no lock, so two concurrent refreshes at the top of the hour
        can both mint. That costs one duplicate token request and both tokens
        are valid; a single-flight future is the upgrade if it ever matters.
        """
        if self._token is not None and time.monotonic() < self._expires_at:
            return {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}
        form = {
            "grant_type": "client_credentials",
            "scope": self.scope,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": self._assertion(),
        }
        kwargs = {"timeout": timeout} if timeout is not None else {}
        try:
            resp = await self._http.post(self._token_url, data=form, **kwargs)
        except httpx.HTTPError as exc:
            raise OktaCredentialError(
                f"token request failed ({type(exc).__name__}: {exc})", definitive=False
            ) from exc
        if resp.status_code in (400, 401, 403):
            # invalid_client (wrong key, deleted or deactivated app) and
            # invalid_scope (the okta.users.read grant is missing) both land
            # here. Okta's `error` code is a fixed vocabulary, safe to log; the
            # description is not echoed.
            # A body that is JSON but not an object (a proxy's bare string or
            # list) must not raise out of here either.
            try:
                body = resp.json()
                code = str(body.get("error", ""))[:40] if isinstance(body, dict) else ""
            except ValueError:
                code = ""
            raise OktaCredentialError(
                f"token endpoint HTTP {resp.status_code} {code}".rstrip(), definitive=True
            )
        if resp.status_code != 200:
            raise OktaCredentialError(f"token endpoint HTTP {resp.status_code}", definitive=False)
        try:
            body = resp.json()
            token = body["access_token"]
            lifetime = int(body.get("expires_in", 3600))
        except (ValueError, KeyError, TypeError) as exc:
            raise OktaCredentialError(
                f"unreadable token response ({type(exc).__name__})", definitive=False
            ) from exc
        if not isinstance(token, str) or not token or not token.isascii():
            # httpx would raise building the header from this, and not as an
            # httpx.HTTPError.
            raise OktaCredentialError(
                "token response carried no usable access_token", definitive=False
            )
        self._token = token
        self._expires_at = time.monotonic() + max(0, lifetime - self._SKEW)
        return {"Authorization": f"Bearer {token}", "Accept": "application/json"}


class OktaUserStatus:
    """Asks Okta whether an email still belongs to an account that can log in."""

    def __init__(
        self,
        *,
        issuer: str,
        admin_token: str | None = None,
        service_client_id: str | None = None,
        service_key: jwt.PyJWK | None = None,
        ttl: int = USER_STATUS_CACHE_TTL,
        timeout: float = USER_STATUS_TIMEOUT,
        server: str = "",
    ) -> None:
        if not admin_token and not (service_client_id and service_key):
            raise ValueError("OktaUserStatus needs an SSWS token or a service app client id + key")
        self._base = admin_base(issuer)
        self._ttl = ttl
        # Only for the log lines: a fleet-wide "this check is OFF" alarm has to
        # say which of the seven servers is shouting.
        self._server = server
        # One-shot latch for the canary below. Set BEFORE the request, not after,
        # so two concurrent first refreshes ask Okta about the token once.
        self._token_verified = False
        # email -> monotonic deadline. ALLOW decisions only, and monotonic so a
        # clock adjustment cannot extend one. shortcut: a plain dict with
        # opportunistic pruning, no lock — two concurrent refreshes for the same
        # user can both miss and both call Okta, which costs one duplicate GET
        # and gets the same answer. An asyncio.Lock per email (or one shared
        # single-flight map) is the upgrade if admin-API quota ever bites.
        self._allowed_until: dict[str, float] = {}
        # Same lifetime trade as OktaOIDC's client: one keep-alive client for the
        # life of the process, no close() hook, because the provider is built by
        # the wiring helper and the app lifespan never sees it.
        self._http = httpx.AsyncClient(timeout=timeout)
        # The service app wins when both are configured: it is the narrower
        # credential, and a leftover SSWS token should not keep being used.
        self._service: OktaServiceAppAuth | None = None
        self._canary_credential_failure: str | None = None
        self._headers: dict[str, str] = {}
        if service_client_id and service_key:
            self._service = OktaServiceAppAuth(
                base=self._base, client_id=service_client_id, key=service_key, http=self._http
            )
            # `/users/me` is "the user this token belongs to", and an app token
            # belongs to no user (Okta answers 403 E0000005). A one-row list
            # proves the same two things — the credential is accepted and it can
            # read users.
            self._canary_url = f"{self._base}/api/v1/users?limit=1"
            self._cred = "the Okta service app (OKTA_SERVICE_CLIENT_ID / OKTA_SERVICE_PRIVATE_KEY)"
            self._fix = (
                "Check the app is ACTIVE in Okta, that its public key matches "
                "OKTA_SERVICE_PRIVATE_KEY, that okta.users.read is granted, and that it "
                "holds the Read-Only Administrator role."
            )
        else:
            self._headers = {"Authorization": f"SSWS {admin_token}", "Accept": "application/json"}
            self._canary_url = f"{self._base}/api/v1/users/me"
            self._cred = "OKTA_ADMIN_TOKEN"
            self._fix = "Re-mint the token from a READ-ONLY Okta admin account."

    async def _auth_headers(self, *, timeout: float | None = None) -> dict[str, str]:
        """Static for SSWS; a cached Bearer token for the service app."""
        if self._service is None:
            return self._headers
        try:
            return await self._service.headers(timeout=timeout)
        except OktaCredentialError:
            raise
        except Exception as exc:  # noqa: BLE001
            # check() and verify_admin_token() promise never to raise, because a
            # raise there is a 500 on the token endpoint of every server. Anything
            # unforeseen in signing or parsing becomes "unavailable" (fail open),
            # named by type only so nothing secret rides along in the message.
            raise OktaCredentialError(
                f"unexpected {type(exc).__name__} building the Okta credential", definitive=False
            ) from None

    async def verify_admin_token(self) -> None:
        """Ask Okta once whether OKTA_ADMIN_TOKEN is a credential it accepts.

        Runs on first use rather than at construction because the provider is
        built synchronously — the wiring helpers have no async boot hook and the
        app's event loop usually does not exist yet — and scheduling a
        fire-and-forget task from `__init__` would put an unawaited network call
        in every consumer's startup path. First use is the first refresh, so in
        a live fleet this lands within the hour and always before the first
        answer this checker gives is trusted.

        Never raises and never denies: its entire output is one log line saying
        which of the three states the check is really in.
        """
        self._token_verified = True
        url = self._canary_url
        common = {"event_category": "auth.config", "server": self._server}
        try:
            headers = await self._auth_headers(timeout=USER_STATUS_BOOT_TIMEOUT)
        except OktaCredentialError as exc:
            self._canary_credential_failure = exc.reason
            if exc.definitive:
                self._log_effectively_off(exc.reason, common)
            else:
                logger.warning(
                    "Could not verify %s against Okta (%s); the refresh-time "
                    "user-status check is configured but unproven. Watch for "
                    "auth.refresh.status_check_unavailable.",
                    self._cred,
                    exc.reason,
                    extra={**common, "event_category": "auth.config.warning"},
                )
            return
        try:
            resp = await self._http.get(url, headers=headers, timeout=USER_STATUS_BOOT_TIMEOUT)
        except httpx.HTTPError as exc:
            # Indeterminate, not bad: the token may be perfectly good and Okta
            # merely unreachable right now. Every real lookup fails open and
            # warns on its own, so this does not need to escalate.
            logger.warning(
                "Could not verify %s against Okta (%s: %s); the refresh-time "
                "user-status check is configured but unproven. Watch for "
                "auth.refresh.status_check_unavailable.",
                self._cred,
                type(exc).__name__,
                exc,
                extra={**common, "event_category": "auth.config.warning"},
            )
            return

        if resp.status_code in (401, 403):
            # Definitive. Every lookup this token makes will 401/403, and because
            # the check fails open, every one of them allows the refresh: the
            # offboarding tail is silently back to REFRESH_TTL while the config
            # says otherwise. ERROR because nothing else in this module can tell
            # an operator that the feature they turned on is not running.
            if self._service is not None:
                self._service.invalidate()
            self._log_effectively_off(f"HTTP {resp.status_code}", common)
            return

        if resp.status_code != 200:
            logger.warning(
                "Could not verify %s against Okta (HTTP %d); the refresh-time "
                "user-status check is configured but unproven. Watch for "
                "auth.refresh.status_check_unavailable.",
                self._cred,
                resp.status_code,
                extra={**common, "event_category": "auth.config.warning"},
            )
            return

        logger.info(
            "refresh-time Okta user-status check ENABLED (%ds cache, %s accepted by Okta): a "
            "deactivated Okta account loses access within one access-token lifetime, and an "
            "Okta-confirmed refresh extends the session. Unavailable Okta = the refresh is "
            "allowed, warned about, and extends nothing.",
            self._ttl,
            self._cred,
            extra=common,
        )

    def _log_effectively_off(self, reason: str, common: dict[str, str]) -> None:
        """The one line an operator must not miss; the Better Stack alert keys on
        "user-status check is EFFECTIVELY OFF", so keep that phrase intact."""
        logger.error(
            "refresh-time Okta user-status check is EFFECTIVELY OFF: Okta rejected "
            "%s (%s). Every refresh will fail open, so a deactivated Okta account keeps "
            "working for up to REFRESH_TTL (7 days). %s",
            self._cred,
            reason,
            self._fix,
            extra={**common, "event_category": "auth.config.error"},
        )

    async def check(self, email: str) -> StatusVerdict:
        """Allow-or-deny for one email. Never raises."""
        if not email:
            # No email claim, nothing to ask about. Fail open for the same reason
            # a 5xx does: this is our gap, not the user's, and denying here would
            # break every session whose token predates an email claim.
            self._unavailable(email, "the token carries no email claim")
            return StatusVerdict(True, "unchecked")

        if not self._token_verified:
            # Before the first real answer is trusted, once per process. Sits
            # after the no-email guard so a token with nothing to look up does
            # not trigger an Okta round-trip either.
            await self.verify_admin_token()
            if self._canary_credential_failure is not None:
                # The canary could not get a credential a moment ago; asking
                # again inside this same refresh would double the wait claude.ai
                # is sitting through for the same answer. Fail open now.
                reason, self._canary_credential_failure = self._canary_credential_failure, None
                self._unavailable(email, reason)
                return StatusVerdict(True, "unavailable")

        now = time.monotonic()
        deadline = self._allowed_until.get(email)
        if deadline is not None and deadline > now:
            # Confirmed: an entry exists only because Okta answered with a login
            # status inside the last USER_STATUS_CACHE_TTL (unavailable results
            # are never cached).
            return StatusVerdict(True, "cached", confirmed=True)
        self._prune(now)

        # quote() with no safe characters: an email is a path SEGMENT here, and
        # "+" tags or a stray "/" would otherwise re-target the request.
        url = f"{self._base}/api/v1/users/{quote(email, safe='')}"
        try:
            headers = await self._auth_headers()
        except OktaCredentialError as exc:
            # No token, no question to ask. Same policy as an unreachable Users
            # API: ours to fix, so allow and warn.
            self._unavailable(email, exc.reason)
            return StatusVerdict(True, "unavailable")
        try:
            resp = await self._http.get(url, headers=headers)
        except httpx.HTTPError as exc:
            # Covers timeouts, DNS and connection failures — httpx.TimeoutException
            # is a subclass — and never lets an admin-API problem become a 500 on
            # the token endpoint.
            self._unavailable(email, f"{type(exc).__name__}: {exc}")
            return StatusVerdict(True, "unavailable")

        if resp.status_code == 404:
            return StatusVerdict(False, "NOT_FOUND")
        if resp.status_code != 200:
            # 401/403 (SSWS token revoked, rotated, or under-scoped), 429, 5xx.
            # All of them are misconfiguration or capacity on our side, so they
            # get the fail-open path rather than every staff member's session.
            if resp.status_code == 401 and self._service is not None:
                # A Bearer token Okta no longer honors (revoked, or the app was
                # deactivated and re-activated): drop it so the next refresh
                # asks for a new one instead of replaying this one for an hour.
                self._service.invalidate()
            self._unavailable(email, f"HTTP {resp.status_code}")
            return StatusVerdict(True, "unavailable")

        try:
            body = resp.json()
        except ValueError as exc:  # includes json.JSONDecodeError
            self._unavailable(email, f"unreadable response body: {exc}")
            return StatusVerdict(True, "unavailable")

        # A 200 carrying valid JSON that is not an object — a list, a bare
        # string, a number — comes from something that is not the Users API: a
        # proxy, a WAF interstitial, an error envelope. `.get()` on it raises
        # AttributeError straight out of check(), whose contract is that it never
        # raises, and on the token endpoint of seven servers that is a fleet-wide
        # 500 rather than the fail-open this module promises. Unreadable is
        # unreadable, whatever shape it arrives in.
        #
        # A dict with no "status" is deliberately NOT this case: that is Okta
        # answering, and an answer we cannot read a login status out of denies
        # (see below) — the gate must not widen just because a field moved.
        if not isinstance(body, dict):
            self._unavailable(email, f"response body is JSON {type(body).__name__}, not an object")
            return StatusVerdict(True, "unavailable")
        status = str(body.get("status") or "")

        if status in OKTA_LOGIN_STATUSES:
            self._allowed_until[email] = time.monotonic() + self._ttl
            return StatusVerdict(True, status, confirmed=True)
        # Deny decisions are NEVER cached: a deactivation has to bite on the next
        # refresh, and there is no volume to save — a denied session stops
        # refreshing. It also means re-activating someone in Okta works
        # immediately instead of after a cache window.
        return StatusVerdict(False, status or "UNKNOWN")

    def _prune(self, now: float) -> None:
        """Drop expired entries. Keyed by email, so the live set is bounded by
        headcount — this exists so a long-running process does not accumulate
        every person who ever refreshed."""
        for email, deadline in list(self._allowed_until.items()):
            if deadline <= now:
                self._allowed_until.pop(email, None)

    def _unavailable(self, email: str, reason: str) -> None:
        """Fail open, loudly. See the module docstring for why open."""
        logger.warning(
            "Okta user-status check unavailable; allowing the refresh (%s)",
            reason,
            extra={
                "user": email or "(no email claim)",
                "reason": reason,
                "event_category": "auth.refresh.status_check_unavailable",
            },
        )
