"""v1.5 — the session extends only on a positive answer from Okta.

The rule under test (see grants.refresh_token_grant): a refresh moves the
refresh token's expiry to now + REFRESH_TTL only when the user-status check is
configured AND Okta confirmed the account for this refresh (live, or from the
allow cache). Capped at `auth_time` + MAX_SESSION_TTL. Every other path —
check not configured, or a fail-open allow — keeps the original horizon to the
second, which is the pre-v1.5 behavior the older horizon suites still pin.

Most tests drive the grant directly with a frozen clock and a fake checker,
because the interesting moments are days apart. A verify function that skips
PyJWT's own time checks stands in for provider._verify there; the grant's own
horizon check is what is being exercised. The end-to-end class at the bottom
runs the real provider against respx-stubbed Okta.
"""

from __future__ import annotations

import logging
import time

import httpx
import jwt
import pytest
import respx
from conftest import (
    BASE,
    OKTA_ADMIN_TOKEN,
    SECRET,
    SLUG,
    USER,
    decode,
    make_client,
    make_provider,
    mint_raw,
    okta_me_url,
    okta_user_url,
)

from fga_mcp_auth.constants import ACCESS_TTL, MAX_SESSION_TTL, REFRESH_TTL
from fga_mcp_auth.grants import (
    GrantContext,
    TokenError,
    authorization_code_grant,
    refresh_token_grant,
    session_start_from,
)
from fga_mcp_auth.user_status import StatusVerdict

DAY = 24 * 3600
T0 = 1_900_000_000  # the interactive login, on the frozen clock

CONFIRMED_ACTIVE = StatusVerdict(True, "ACTIVE", confirmed=True)
CONFIRMED_CACHED = StatusVerdict(True, "cached", confirmed=True)
FAIL_OPEN = [StatusVerdict(True, "unavailable"), StatusVerdict(True, "unchecked")]


class FakeStatus:
    """Stands in for OktaUserStatus: answers every check with one verdict."""

    def __init__(self, verdict: StatusVerdict) -> None:
        self.verdict = verdict
        self.calls = 0

    async def check(self, email: str) -> StatusVerdict:
        self.calls += 1
        return self.verdict


class Clock:
    def __init__(self, now: int = T0) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


def verify_ignoring_time(token: str) -> dict | None:
    """Signature, iss, aud and typ — but not exp/iat, which are relative to the
    real clock and would reject tokens minted on the frozen one."""
    try:
        claims = jwt.decode(
            token,
            SECRET,
            algorithms=["HS256"],
            issuer=BASE,
            audience=SLUG,
            options={"verify_exp": False, "verify_iat": False},
        )
    except jwt.InvalidTokenError:
        return None
    return claims if claims.get("typ") == "refresh" else None


def ctx_with(status: FakeStatus | None, clock: Clock) -> GrantContext:
    provider = make_provider()
    return GrantContext(
        settings=provider.settings, mint=provider._mint, now=clock, user_status=status
    )


async def login(ctx: GrantContext) -> str:
    """The authorization-code grant at the clock's current time -> refresh token."""
    return (await authorization_code_grant(ctx, make_client(), [], dict(USER))).refresh_token


async def refresh(ctx: GrantContext, token: str):
    return await refresh_token_grant(ctx, make_client(), verify_ignoring_time, token, [])


def legacy_refresh(*, iat: int, exp: int, **claims) -> str:
    """A v1.4-shaped refresh token: everything but `auth_time`."""
    return mint_raw(SECRET, typ="refresh", iat=iat, exp=exp, **claims)


class TestSessionStartClaim:
    async def test_login_stamps_auth_time_at_the_login(self):
        clock = Clock()
        token = await login(ctx_with(None, clock))
        claims = verify_ignoring_time(token)
        assert claims["auth_time"] == claims["iat"] == T0
        assert claims["exp"] == T0 + REFRESH_TTL

    async def test_access_tokens_do_not_carry_it(self):
        out = await authorization_code_grant(ctx_with(None, Clock()), make_client(), [], dict(USER))
        assert "auth_time" not in jwt.decode(out.access_token, options={"verify_signature": False})

    @pytest.mark.parametrize(
        "status", [None, FakeStatus(CONFIRMED_ACTIVE), FakeStatus(FAIL_OPEN[0])]
    )
    async def test_every_refresh_copies_it_unchanged(self, status):
        clock = Clock()
        ctx = ctx_with(status, clock)
        token = await login(ctx)
        for _ in range(4):
            clock.now += DAY
            token = (await refresh(ctx, token)).refresh_token
            assert verify_ignoring_time(token)["auth_time"] == T0

    def test_the_token_version_is_unchanged(self):
        """Additive claim: a v1.4 build reading a v1.5 token ignores it, so a
        rollback does not log anyone out."""
        from fga_mcp_auth import TOKEN_VERSION

        assert TOKEN_VERSION == 1


class TestConfirmedRefreshExtends:
    async def test_a_confirmed_refresh_on_day_six_buys_seven_more_days(self):
        clock = Clock()
        ctx = ctx_with(FakeStatus(CONFIRMED_ACTIVE), clock)
        token = await login(ctx)
        clock.now = T0 + 6 * DAY
        out = await refresh(ctx, token)
        assert verify_ignoring_time(out.refresh_token)["exp"] == clock.now + REFRESH_TTL
        assert verify_ignoring_time(out.refresh_token)["exp"] - T0 == 13 * DAY

    async def test_a_cached_allow_extends_too(self):
        """The cache only ever holds Okta's own allow, so it counts as an answer."""
        clock = Clock()
        ctx = ctx_with(FakeStatus(CONFIRMED_CACHED), clock)
        token = await login(ctx)
        clock.now = T0 + 3 * DAY
        out = await refresh(ctx, token)
        assert verify_ignoring_time(out.refresh_token)["exp"] == clock.now + REFRESH_TTL

    async def test_the_access_token_gets_its_full_hour(self):
        """Capped by the NEW remaining life, which is days now."""
        clock = Clock()
        ctx = ctx_with(FakeStatus(CONFIRMED_ACTIVE), clock)
        token = await login(ctx)
        clock.now = T0 + 7 * DAY - 30  # 30s left on the old horizon
        out = await refresh(ctx, token)
        assert out.expires_in == ACCESS_TTL

    async def test_a_daily_user_stays_signed_in_until_the_ceiling(self):
        clock = Clock()
        ctx = ctx_with(FakeStatus(CONFIRMED_ACTIVE), clock)
        token = await login(ctx)
        for day in range(1, 90):
            clock.now = T0 + day * DAY
            token = (await refresh(ctx, token)).refresh_token
        assert verify_ignoring_time(token)["exp"] == T0 + MAX_SESSION_TTL

    async def test_the_ceiling_caps_the_expiry_and_then_refuses(self):
        clock = Clock()
        ctx = ctx_with(FakeStatus(CONFIRMED_ACTIVE), clock)
        token = await login(ctx)
        exps = []
        for _ in range(20):  # every 6 days: well past day 90
            clock.now += 6 * DAY
            try:
                token = (await refresh(ctx, token)).refresh_token
            except TokenError as exc:
                assert exc.error == "invalid_grant"
                assert "expired" in exc.error_description
                break
            exps.append(verify_ignoring_time(token)["exp"])
        else:
            pytest.fail("the session outlived MAX_SESSION_TTL")
        assert max(exps) == T0 + MAX_SESSION_TTL
        assert clock.now >= T0 + MAX_SESSION_TTL
        assert exps == sorted(exps), "the expiry moved backwards"

    async def test_a_refresh_at_the_ceiling_second_is_invalid_grant(self):
        clock = Clock()
        ctx = ctx_with(FakeStatus(CONFIRMED_ACTIVE), clock)
        token = mint_raw(
            SECRET,
            typ="refresh",
            iat=T0 + 89 * DAY,
            exp=T0 + MAX_SESSION_TTL + 10,  # cannot be minted honestly; cap anyway
            auth_time=T0,
        )
        clock.now = T0 + MAX_SESSION_TTL
        with pytest.raises(TokenError) as exc:
            await refresh(ctx, token)
        assert exc.value.error == "invalid_grant"

    async def test_the_ceiling_is_logged_as_its_own_event(self, caplog):
        clock = Clock()
        ctx = ctx_with(FakeStatus(CONFIRMED_ACTIVE), clock)
        token = mint_raw(SECRET, typ="refresh", iat=T0 + 89 * DAY, exp=T0 + 91 * DAY, auth_time=T0)
        clock.now = T0 + 90 * DAY
        with caplog.at_level(logging.INFO), pytest.raises(TokenError):
            await refresh(ctx, token)
        assert "auth.refresh.session_ceiling" in [
            getattr(r, "event_category", "") for r in caplog.records
        ]

    async def test_a_confirmed_refresh_never_shortens_the_expiry(self):
        """now + 7d can be EARLIER than a horizon set by a later-looking token
        only through the ceiling; outside it, max() keeps the old one."""
        clock = Clock()
        ctx = ctx_with(FakeStatus(CONFIRMED_ACTIVE), clock)
        token = mint_raw(SECRET, typ="refresh", iat=T0, exp=T0 + 10 * DAY, auth_time=T0)
        clock.now = T0 + DAY
        out = await refresh(ctx, token)
        assert verify_ignoring_time(out.refresh_token)["exp"] == T0 + 10 * DAY

    async def test_an_extension_is_logged(self, caplog):
        clock = Clock()
        ctx = ctx_with(FakeStatus(CONFIRMED_ACTIVE), clock)
        token = await login(ctx)
        clock.now += DAY
        with caplog.at_level(logging.INFO):
            await refresh(ctx, token)
        record = next(
            r for r in caplog.records if getattr(r, "event_category", "") == "auth.refresh.extended"
        )
        assert record.extended_by == DAY


class TestFailOpenNeverExtends:
    """The laundering bug's new disguise. An unconfirmed allow must leave the
    expiry exactly where it was, or an Okta outage becomes a slide."""

    @pytest.mark.parametrize("verdict", FAIL_OPEN, ids=lambda v: v.status)
    async def test_a_fail_open_refresh_keeps_the_original_horizon(self, verdict):
        clock = Clock()
        ctx = ctx_with(FakeStatus(verdict), clock)
        token = await login(ctx)
        clock.now = T0 + 6 * DAY
        out = await refresh(ctx, token)
        assert verify_ignoring_time(out.refresh_token)["exp"] == T0 + REFRESH_TTL

    @pytest.mark.parametrize("verdict", FAIL_OPEN, ids=lambda v: v.status)
    async def test_a_tight_loop_during_an_outage_never_moves_the_expiry(self, verdict):
        clock = Clock()
        ctx = ctx_with(FakeStatus(verdict), clock)
        token = await login(ctx)
        clock.now = T0 + REFRESH_TTL - 50  # the final minute, where the floor bit
        for hop in range(12):
            clock.now += 4
            token = (await refresh(ctx, token)).refresh_token
            assert verify_ignoring_time(token)["exp"] == T0 + REFRESH_TTL, f"moved on hop {hop}"
        clock.now = T0 + REFRESH_TTL
        with pytest.raises(TokenError):
            await refresh(ctx, token)

    async def test_an_outage_after_confirmed_refreshes_leaves_seven_days_from_the_last_one(self):
        clock = Clock()
        status = FakeStatus(CONFIRMED_ACTIVE)
        ctx = ctx_with(status, clock)
        token = await login(ctx)
        for day in range(1, 21):  # daily, confirmed; day 20 -> exp day 27
            clock.now = T0 + day * DAY
            token = (await refresh(ctx, token)).refresh_token
        status.verdict = FAIL_OPEN[0]
        while True:
            clock.now += 3600
            try:
                token = (await refresh(ctx, token)).refresh_token
            except TokenError:
                break
            assert verify_ignoring_time(token)["exp"] == T0 + 27 * DAY
        assert clock.now >= T0 + 27 * DAY

    async def test_a_truthy_non_bool_confirmed_does_not_extend(self):
        """Only the explicit True a real Okta answer sets counts."""
        clock = Clock()
        ctx = ctx_with(FakeStatus(StatusVerdict(True, "ACTIVE", confirmed="yes")), clock)
        token = await login(ctx)
        clock.now += DAY
        out = await refresh(ctx, token)
        assert verify_ignoring_time(out.refresh_token)["exp"] == T0 + REFRESH_TTL


class TestCheckNotConfigured:
    """No checker: the pre-v1.5 path, unchanged."""

    async def test_the_horizon_is_the_login_plus_seven_days(self):
        clock = Clock()
        ctx = ctx_with(None, clock)
        token = await login(ctx)
        for day in (1, 3, 6):
            clock.now = T0 + day * DAY
            token = (await refresh(ctx, token)).refresh_token
            assert verify_ignoring_time(token)["exp"] == T0 + REFRESH_TTL
        clock.now = T0 + REFRESH_TTL
        with pytest.raises(TokenError) as exc:
            await refresh(ctx, token)
        assert exc.value.error == "invalid_grant"

    async def test_the_access_token_is_capped_by_the_original_horizon(self):
        clock = Clock()
        ctx = ctx_with(None, clock)
        token = await login(ctx)
        clock.now = T0 + REFRESH_TTL - 5
        out = await refresh(ctx, token)
        assert out.expires_in == 5


class TestLegacyAndNonsensicalClaims:
    async def test_a_v14_token_starts_its_session_at_its_first_refresh(self):
        clock = Clock(T0 + 5 * DAY)
        ctx = ctx_with(FakeStatus(CONFIRMED_ACTIVE), clock)
        token = legacy_refresh(iat=T0, exp=T0 + REFRESH_TTL)
        out = await refresh(ctx, token)
        claims = verify_ignoring_time(out.refresh_token)
        assert claims["auth_time"] == T0 + 5 * DAY
        assert claims["exp"] == clock.now + REFRESH_TTL

    async def test_a_v14_token_reaches_the_ceiling_ninety_days_after_that(self):
        clock = Clock(T0 + 5 * DAY)
        ctx = ctx_with(FakeStatus(CONFIRMED_ACTIVE), clock)
        token = legacy_refresh(iat=T0, exp=T0 + REFRESH_TTL)
        first = clock.now
        with pytest.raises(TokenError):
            while True:
                token = (await refresh(ctx, token)).refresh_token
                assert verify_ignoring_time(token)["exp"] <= first + MAX_SESSION_TTL
                clock.now += 5 * DAY
        assert clock.now >= first + MAX_SESSION_TTL

    async def test_a_v14_token_with_the_check_off_is_stamped_but_not_extended(self):
        clock = Clock(T0 + DAY)
        ctx = ctx_with(None, clock)
        token = legacy_refresh(iat=T0, exp=T0 + REFRESH_TTL)
        claims = verify_ignoring_time((await refresh(ctx, token)).refresh_token)
        assert claims["exp"] == T0 + REFRESH_TTL
        assert claims["auth_time"] == T0 + DAY

    @pytest.mark.parametrize(
        "bad",
        [
            "1900000000",
            1_900_000_000.5,
            True,
            False,
            None,
            -1,
            0,
            [T0],
            {"t": T0},
            T0 + 365 * DAY,  # in the future
            2**62,
        ],
        ids=lambda v: repr(v)[:20],
    )
    async def test_a_nonsensical_auth_time_never_buys_more_than_ninety_days_from_now(self, bad):
        clock = Clock(T0 + 10 * DAY)
        ctx = ctx_with(FakeStatus(CONFIRMED_ACTIVE), clock)
        token = mint_raw(SECRET, typ="refresh", iat=T0 + 9 * DAY, exp=T0 + 16 * DAY, auth_time=bad)
        first = clock.now
        out = await refresh(ctx, token)
        claims = verify_ignoring_time(out.refresh_token)
        assert claims["auth_time"] == first
        while True:
            clock.now += 6 * DAY
            try:
                out = await refresh(ctx, out.refresh_token)
            except TokenError:
                break
            assert verify_ignoring_time(out.refresh_token)["exp"] <= first + MAX_SESSION_TTL

    async def test_an_auth_time_after_the_tokens_own_iat_is_not_trusted(self):
        clock = Clock(T0 + 10 * DAY)
        claims = {"auth_time": T0 + 9 * DAY, "iat": T0 + 8 * DAY}
        assert session_start_from(claims, clock.now) is None

    def test_a_sane_auth_time_is_returned_as_is(self):
        assert session_start_from({"auth_time": T0, "iat": T0 + DAY}, T0 + 2 * DAY) == T0

    async def test_a_nonsensical_auth_time_is_logged(self, caplog):
        clock = Clock(T0 + DAY)
        ctx = ctx_with(None, clock)
        token = mint_raw(
            SECRET, typ="refresh", iat=T0, exp=T0 + REFRESH_TTL, auth_time="\nforged line"
        )
        with caplog.at_level(logging.WARNING):
            await refresh(ctx, token)
        record = next(
            r
            for r in caplog.records
            if getattr(r, "event_category", "") == "auth.refresh.bad_session_start"
        )
        assert record.server == SLUG

    async def test_a_legacy_token_is_not_logged_as_nonsensical(self, caplog):
        clock = Clock(T0 + DAY)
        ctx = ctx_with(None, clock)
        with caplog.at_level(logging.WARNING):
            await refresh(ctx, legacy_refresh(iat=T0, exp=T0 + REFRESH_TTL))
        assert "auth.refresh.bad_session_start" not in [
            getattr(r, "event_category", "") for r in caplog.records
        ]


class TestDeactivatedStillRefused:
    @pytest.mark.parametrize("status", ["SUSPENDED", "DEPROVISIONED", "NOT_FOUND"])
    async def test_a_denied_account_is_invalid_grant_mid_session(self, status):
        clock = Clock()
        ctx = ctx_with(FakeStatus(StatusVerdict(False, status)), clock)
        token = await login(ctx)
        clock.now += DAY
        with pytest.raises(TokenError) as exc:
            await refresh(ctx, token)
        assert exc.value.error == "invalid_grant"
        assert exc.value.error_description == "Refresh token is not valid; re-authenticate."

    async def test_a_deny_carrying_confirmed_true_is_still_a_deny(self):
        """`allow` decides; `confirmed` only matters once allowed."""
        clock = Clock()
        ctx = ctx_with(FakeStatus(StatusVerdict(False, "SUSPENDED", confirmed=True)), clock)
        token = await login(ctx)
        with pytest.raises(TokenError):
            await refresh(ctx, token)


# --- the real provider and the real checker, Okta stubbed ---------------------


def stub_okta(*, status: str = "ACTIVE", side_effect=None):
    respx.get(okta_me_url()).mock(return_value=httpx.Response(200, json={"id": "00uadmin"}))
    route = respx.get(okta_user_url(USER["email"]))
    if side_effect is not None:
        return route.mock(side_effect=side_effect)
    return route.mock(return_value=httpx.Response(200, json={"id": USER["sub"], "status": status}))


class TestEndToEnd:
    async def _exchange(self, provider, client, token):
        rt = await provider.load_refresh_token(client, token)
        assert rt is not None
        return await provider.exchange_refresh_token(client, rt, [])

    async def test_the_checkers_verdicts_carry_confirmed(self):
        provider = make_provider(okta_admin_token=OKTA_ADMIN_TOKEN)
        checker = provider._user_status
        with respx.mock:
            stub_okta(status="ACTIVE")
            live = await checker.check(USER["email"])
            cached = await checker.check(USER["email"])
        assert (live.confirmed, cached.confirmed) == (True, True)
        assert cached.status == "cached"
        assert (await checker.check("")).confirmed is False  # "unchecked"
        checker._allowed_until.clear()
        with respx.mock:
            stub_okta(side_effect=httpx.ConnectError("down"))
            assert (await checker.check(USER["email"])).confirmed is False

    async def test_a_live_active_answer_extends_a_short_token(self):
        provider = make_provider(okta_admin_token=OKTA_ADMIN_TOKEN)
        client = make_client()
        token = provider._mint("refresh", client.client_id, [], USER, 600)
        with respx.mock:
            stub_okta(status="ACTIVE")
            out = await self._exchange(provider, client, token)
        exp = decode(out.refresh_token)["exp"]
        assert abs(exp - (int(time.time()) + REFRESH_TTL)) <= 2

    async def test_an_unreachable_okta_does_not_extend(self):
        provider = make_provider(okta_admin_token=OKTA_ADMIN_TOKEN)
        client = make_client()
        token = provider._mint("refresh", client.client_id, [], USER, 600)
        with respx.mock:
            stub_okta(side_effect=httpx.ConnectError("down"))
            for _ in range(5):
                token = (await self._exchange(provider, client, token)).refresh_token
        assert decode(token)["exp"] - decode(token)["iat"] <= 600

    async def test_a_full_login_then_refresh_carries_the_session_start(self):
        from conftest import complete_login

        provider = make_provider(okta_admin_token=OKTA_ADMIN_TOKEN)
        client, tokens = await complete_login(provider)
        start = decode(tokens.refresh_token)["auth_time"]
        with respx.mock:
            stub_okta(status="ACTIVE")
            out = await self._exchange(provider, client, tokens.refresh_token)
        assert decode(out.refresh_token)["auth_time"] == start
