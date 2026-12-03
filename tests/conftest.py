"""Shared fixtures. Everything is offline: Okta discovery metadata is primed on
the OktaOIDC instance, the JWKS is a fake that hands back a locally generated RSA
public key, and the Okta token endpoint is stubbed with respx. No network, ever.

Ported from fga-quorum-mcp's tests/test_oauth.py (the 118-test suite that gates
the live Okta deployment), re-homed to package imports.
"""

from __future__ import annotations

import time
from http.cookies import SimpleCookie
from types import SimpleNamespace
from urllib.parse import parse_qs, quote, urlencode, urlparse

import httpx
import jwt
import pytest
import respx
from mcp.server.auth.provider import AuthorizationParams
from mcp.shared.auth import OAuthClientInformationFull

from fga_mcp_auth import FGAAuthProvider, Settings
from fga_mcp_auth._compat import sdk_major

SDK_MAJOR = sdk_major()

SECRET = "test-secret-at-least-32-bytes-long-for-hs256"
OTHER_SECRET = "attacker-secret-also-at-least-32-bytes-long"
HOST = "fga-example-mcp.ondigitalocean.app"
BASE = f"https://{HOST}"
SLUG = "fga-quorum"
OTHER_SLUG = "fga-ob3"
# The static bearer is slug-bound when it carries the "<MCP_SERVER_SLUG>."
# prefix, which is required at boot by default (MCP_REQUIRE_BOUND_BEARER).
# Helpers derive it from the slug under test so a provider built for another
# server gets that server's bearer, exactly as the fleet should be configured.
SERVICE_SECRET = "static-service-token-for-verify-deployed"
SERVICE_TOKEN = f"{SLUG}.{SERVICE_SECRET}"
# What quorum and ob3 have set today: no slug, no structure. Refused at boot
# unless the retrofit escape hatch MCP_REQUIRE_BOUND_BEARER=false is set.
UNBOUND_SERVICE_TOKEN = "one-bearer-set-on-every-do-app"
_DERIVE_SERVICE_TOKEN = object()  # sentinel: "whatever suits this slug"


def service_token_for(slug: str) -> str:
    return f"{slug}.{SERVICE_SECRET}"


OKTA_ISSUER = "https://example.okta.com"
OKTA_CLIENT_ID = "0oaEXAMPLECLIENTID000"
OKTA_CLIENT_SECRET = "okta-client-secret"
# SSWS token for the refresh-time user-status check (v1.1). Unset by default in
# every fixture, so the whole suite runs the v1.0.0 path unless a test opts in.
OKTA_ADMIN_TOKEN = "00ssws-read-only-admin-token"
OKTA_META = {
    "issuer": OKTA_ISSUER,
    "authorization_endpoint": f"{OKTA_ISSUER}/oauth2/v1/authorize",
    "token_endpoint": f"{OKTA_ISSUER}/oauth2/v1/token",
    "jwks_uri": f"{OKTA_ISSUER}/oauth2/v1/keys",
}

CLAUDE_REDIRECT = "https://claude.ai/api/mcp/auth_callback"
PHISH_REDIRECT = "https://phish.example/cb"
HOSTILE = "phish.example"

USER = {"sub": "00u1", "email": "staff@example.org", "name": "Test User", "groups": ["Everyone"]}

# The env vars an HTTP deployment cannot boot without.
REQUIRED_ENV = {
    "MCP_ALLOWED_HOST": HOST,
    "MCP_SERVER_SLUG": SLUG,
    "MCP_TOKEN_SECRET": SECRET,
    "OKTA_ISSUER": OKTA_ISSUER,
    "OKTA_CLIENT_ID": OKTA_CLIENT_ID,
    "OKTA_CLIENT_SECRET": OKTA_CLIENT_SECRET,
}

# Every env var the package reads, so a test can start from a clean slate.
ALL_ENV = [
    *REQUIRED_ENV,
    "MCP_BEARER_TOKEN",
    "OKTA_ALLOWED_GROUPS",
    "OKTA_ALLOWED_EMAIL_DOMAINS",
    "MCP_TOOL_GATING",
    "MCP_REQUIRE_BOUND_BEARER",
    "MCP_ACCEPT_LEGACY_TOKENS",
    "OKTA_ADMIN_TOKEN",
    "OKTA_SERVICE_CLIENT_ID",
    "OKTA_SERVICE_PRIVATE_KEY",
    "MCP_CLIENT_STORE_URL",
    "MCP_PORT",
]


def okta_user_url(email: str) -> str:
    """The admin-API endpoint every status lookup hits, for respx to stub."""
    return f"{OKTA_ISSUER}/api/v1/users/{quote(email, safe='')}"


def okta_me_url() -> str:
    """The one-time OKTA_ADMIN_TOKEN canary (v1.1), fired on the first lookup."""
    return f"{OKTA_ISSUER}/api/v1/users/me"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """The package reads the process environment; a stray real value would make
    these tests pass or fail for the wrong reason."""
    for name in ALL_ENV:
        monkeypatch.delenv(name, raising=False)


# --------------------------------------------------------------------------- #
# RSA signing material for fake Okta id_tokens (generated once per session)
# --------------------------------------------------------------------------- #
_KEYS: tuple[object, object] | None = None


def rsa_keys():
    """(private, public). 2048-bit, generated lazily so import stays cheap."""
    global _KEYS
    if _KEYS is None:
        from cryptography.hazmat.primitives.asymmetric import rsa

        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        _KEYS = (priv, priv.public_key())
    return _KEYS


class FakeJWKS:
    """Stands in for jwt.PyJWKClient — always returns the one key we signed with."""

    def __init__(self, key):
        self._key = key

    def get_signing_key_from_jwt(self, token):  # noqa: ARG002 - signature parity
        return SimpleNamespace(key=self._key)


def make_id_token(*, nonce: str, key=None, **overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": OKTA_ISSUER,
        "aud": OKTA_CLIENT_ID,
        "sub": USER["sub"],
        "email": USER["email"],
        "name": USER["name"],
        "nonce": nonce,
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    claims = {k: v for k, v in claims.items() if v is not None}
    priv, _ = rsa_keys()
    return jwt.encode(claims, key or priv, algorithm="RS256")


# --------------------------------------------------------------------------- #
# Settings / provider / client helpers
# --------------------------------------------------------------------------- #
def make_settings(
    *,
    allowed_groups: frozenset[str] = frozenset(),
    allowed_email_domains: frozenset[str] = frozenset(),
    service_token: str | None | object = _DERIVE_SERVICE_TOKEN,
    secret: str | None = SECRET,
    host: str | None = HOST,
    slug: str | None = SLUG,
    okta: bool = True,
    tool_gating: bool = False,
    require_bound_bearer: bool = True,
    accept_legacy_tokens: bool = False,
    okta_admin_token: str | None = None,
    okta_service_client_id: str | None = None,
    okta_service_private_key: str | None = None,
    client_store_url: str | None = None,
) -> Settings:
    if service_token is _DERIVE_SERVICE_TOKEN:
        service_token = service_token_for(slug) if slug else None
    return Settings(
        allowed_host=host,
        server_slug=slug,
        token_secret=secret,
        bearer_token=service_token,
        okta_issuer=OKTA_ISSUER if okta else None,
        okta_client_id=OKTA_CLIENT_ID if okta else None,
        okta_client_secret=OKTA_CLIENT_SECRET if okta else None,
        okta_admin_token=okta_admin_token,
        okta_service_client_id=okta_service_client_id,
        okta_service_private_key=okta_service_private_key,
        client_store_url=client_store_url,
        allowed_groups=allowed_groups,
        allowed_email_domains=allowed_email_domains,
        tool_gating_enabled=tool_gating,
        require_bound_bearer=require_bound_bearer,
        accept_legacy_tokens=accept_legacy_tokens,
    )


def make_provider(**kwargs) -> FGAAuthProvider:
    settings = kwargs.pop("settings", None) or make_settings(**kwargs)
    provider = FGAAuthProvider(settings)
    if provider._okta is not None:
        # Prime discovery + JWKS so nothing reaches the network.
        provider._okta._meta = dict(OKTA_META)
        provider._okta._jwks = FakeJWKS(rsa_keys()[1])
    return provider


def make_client(
    *redirect_uris: str, client_id: str = "claude-client"
) -> OAuthClientInformationFull:
    return OAuthClientInformationFull(
        client_id=client_id,
        redirect_uris=list(redirect_uris or (CLAUDE_REDIRECT,)),
        grant_types=["authorization_code", "refresh_token"],
    )


def redirect_params(resp) -> dict[str, str]:
    """Query params of a 302's Location — how the OAuth client sees the outcome."""
    return {k: v[0] for k, v in parse_qs(urlparse(resp.headers["location"]).query).items()}


# The browser's cookie jar, keyed by our pending state: what start_login's
# consent click left behind. fake_request attaches it by default, so a callback
# driven directly by a test arrives from the browser that consented — exactly as
# Okta's redirect does in production. Pass cookies={} to arrive from elsewhere.
COOKIE_JAR: dict[str, dict[str, str]] = {}


@pytest.fixture(autouse=True)
def _clean_cookie_jar():
    COOKIE_JAR.clear()
    yield
    COOKIE_JAR.clear()


def fake_request(
    *,
    cookies: dict[str, str] | None = None,
    form: dict[str, str] | None = None,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    **query_params,
) -> SimpleNamespace:
    """Minimal stand-in for a Starlette Request: query_params, cookies, method,
    and an urlencoded body() for the consent POST."""
    if cookies is None:
        state = query_params.get("state") or (form or {}).get("state", "")
        cookies = dict(COOKIE_JAR.get(state, {}))
    raw = urlencode(form or {}).encode()

    async def body() -> bytes:
        return raw

    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    return SimpleNamespace(
        query_params=query_params, cookies=cookies, method=method, body=body, headers=hdrs
    )


def set_cookies(resp) -> dict[str, str]:
    """name -> value for every Set-Cookie on a response."""
    jar = SimpleCookie()
    for header in resp.headers.getlist("set-cookie"):
        jar.load(header)
    return {name: morsel.value for name, morsel in jar.items()}


async def consent(provider: FGAAuthProvider, state: str) -> dict[str, str]:
    """GET the consent page, then POST Continue from the same browser.
    Returns that browser's cookies (also stored in COOKIE_JAR)."""
    page = await provider.handle_login_get(fake_request(state=state, cookies={}))
    assert page.status_code == 200, page.status_code
    cookies = set_cookies(page)
    resp = await provider.handle_login_post(
        fake_request(method="POST", form={"state": state}, cookies=cookies)
    )
    assert resp.status_code == 303, resp.status_code
    cookies = {**cookies, **set_cookies(resp)}
    COOKIE_JAR[state] = cookies
    return cookies


def mint_raw(secret: str, *, audience: str = SLUG, issuer: str = BASE, **claims) -> str:
    """Sign an arbitrary claim set. Models an attacker who has somehow obtained
    the HMAC key, to check what the OTHER checks still catch."""
    now = int(time.time())
    base = {
        "iss": issuer,
        "aud": audience,
        "v": 1,
        "sub": "00u1",
        "email": "staff@example.org",
        "name": "Test User",
        "groups": [],
        "client_id": "claude-client",
        "scope": "",
        "typ": "access",
        "iat": now,
        "exp": now + 3600,
    }
    base.update(claims)
    base = {k: v for k, v in base.items() if v is not None}
    return jwt.encode(base, secret, algorithm="HS256")


def decode(token: str, *, secret: str = SECRET, audience: str = SLUG, issuer: str = BASE) -> dict:
    return jwt.decode(token, secret, algorithms=["HS256"], issuer=issuer, audience=audience)


async def start_login(
    provider: FGAAuthProvider,
    *,
    redirect_uri: str = CLAUDE_REDIRECT,
    state: str | None = "claude-state",
    give_consent: bool = True,
) -> tuple[OAuthClientInformationFull, str]:
    """register -> /authorize -> consent page -> Continue (unless give_consent is
    False, or Okta is unconfigured). Returns (client, our pending state key)."""
    client = make_client(redirect_uri)
    await provider.register_client(client)
    target = await provider.authorize(
        client,
        AuthorizationParams(
            state=state,
            scopes=[],
            code_challenge="c" * 43,
            redirect_uri=redirect_uri,
            redirect_uri_provided_explicitly=True,
        ),
    )
    assert target.startswith("/login?"), target
    pending_state = parse_qs(urlparse(target).query)["state"][0]
    if give_consent and provider._okta is not None:
        await consent(provider, pending_state)
    return client, pending_state


async def run_callback(
    provider: FGAAuthProvider,
    state: str,
    *,
    id_token: str | None = "__default__",
    token_status: int = 200,
    token_body: dict | None = None,
    **extra_query,
):
    """Drive handle_okta_callback with the Okta token endpoint stubbed."""
    if id_token == "__default__":
        id_token = make_id_token(nonce=provider._pending[state]["okta_nonce"])
    body = token_body if token_body is not None else {"id_token": id_token}
    with respx.mock:
        route = respx.post(OKTA_META["token_endpoint"]).mock(
            return_value=httpx.Response(token_status, json=body)
        )
        resp = await provider.handle_okta_callback(
            fake_request(state=state, code="okta-code", **extra_query)
        )
    return resp, route


async def complete_login(provider: FGAAuthProvider):
    """Full happy path -> (client, OAuthToken)."""
    client, state = await start_login(provider)
    resp, _ = await run_callback(provider, state)
    code = parse_qs(urlparse(resp.headers["location"]).query)["code"][0]
    auth_code = await provider.load_authorization_code(client, code)
    return client, await provider.exchange_authorization_code(client, auth_code)


@pytest.fixture
def provider():
    return make_provider()


async def assert_consent_over_http(app, provider: FGAAuthProvider) -> None:
    """The consent step through a real Starlette app and cookie jar: GET renders
    the page and sets the cookie, a POST from that browser 303s to Okta, and a
    POST from a browser without the cookie is refused on our origin."""
    from starlette.testclient import TestClient

    provider._okta._meta = dict(OKTA_META)
    _client, state = await start_login(provider, give_consent=False)
    # No `with`: the custom routes need no lifespan, and the session manager's
    # lifespan can run only once per app.
    browser, stranger = TestClient(app, base_url=BASE), TestClient(app, base_url=BASE)
    page = browser.get(f"/login?state={state}", follow_redirects=False)
    assert page.status_code == 200
    assert 'action="/login"' in page.text
    refused = stranger.post("/login", data={"state": state}, follow_redirects=False)
    assert refused.status_code == 400
    foreign = browser.post(
        "/login",
        data={"state": state},
        headers={"Origin": "https://evil.example"},
        follow_redirects=False,
    )
    assert foreign.status_code == 400
    assert not provider._pending[state].get("consented")
    resp = browser.post(
        "/login", data={"state": state}, headers={"Origin": BASE}, follow_redirects=False
    )
    assert resp.status_code == 303
    assert resp.headers["location"].startswith(OKTA_META["authorization_endpoint"])
    assert provider._pending[state]["consented"] is True
