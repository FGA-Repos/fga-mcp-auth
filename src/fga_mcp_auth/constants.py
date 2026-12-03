"""Shared constants. Values are the reconciled ones from fga-quorum-mcp and
fga-ob3-mcp (identical in both, except where a verdict in the reconciliation map
picked a side). Changing any of these changes fleet-wide behavior."""

from __future__ import annotations

# --- redirect allowlist -----------------------------------------------------
# Loopback hosts may be plain http (a local connector has no cert) on any port
# and path. Loopback is matched EXACTLY — `anything.localhost` and
# `anything.127.0.0.1` used to pass the old suffix rule, which was over-broad for
# no benefit.
LOOPBACK_REDIRECT_HOSTS = frozenset({"localhost", "127.0.0.1"})
# The only host-level grant left. Kept under its public name so consumer imports
# do not break; claude.ai / claude.com moved to EXACT_REDIRECT_URIS in 1.3.0.
ALLOWED_REDIRECT_DOMAINS = LOOPBACK_REDIRECT_HOSTS
# Hosted clients get an EXACT URI, never a domain: a domain grant would let any
# page on that host (or any subdomain) receive our auth codes. Claude's two
# documented remote-connector callbacks, plus Cursor's cloud agent (2026-10-16,
# Nick). Local clients pass via loopback.
EXACT_REDIRECT_URIS = frozenset(
    {
        "https://claude.ai/api/mcp/auth_callback",
        "https://claude.com/api/mcp/auth_callback",
        "https://www.cursor.com/agents/mcp/oauth/callback",
    }
)

# --- lifetimes --------------------------------------------------------------
ACCESS_TTL = 3600  # 1h — short because stateless tokens can't be revoked
# How long a refresh token lives past the last moment Okta vouched for its owner.
#
# Refresh re-mints from the token's own claims, so with no user-status check
# configured nothing re-contacts Okta and this window, counted from the
# interactive login, IS the offboarding exposure: a hard 7 days, never slid.
#
# With the check configured (v1.5), a refresh that Okta positively confirms
# (status in OKTA_LOGIN_STATUSES, live or from the allow cache) moves the expiry
# to now + REFRESH_TTL. That is safe because the bound is now Okta's answer, not
# the clock: a deactivated account is refused at its next refresh. REFRESH_TTL
# becomes the TAIL for when Okta cannot be asked — a fail-open refresh never
# extends anything, so an outage leaves at most 7 days from the last confirmed
# refresh — and MAX_SESSION_TTL below is the absolute ceiling either way.
#
# Still 7d and not longer: it is the worst case whenever the check cannot run
# (unset, dead credential, Okta down), so raising it widens exactly the windows
# nobody is watching. Immediate cut-off would need Okta's own refresh token
# exchanged on each refresh, which we can't do: our tokens are signed but NOT
# encrypted, so embedding an Okta credential in them would hand it to the client.
REFRESH_TTL = 7 * 24 * 3600
# Absolute ceiling on one session, counted from the interactive login (the
# refresh token's `auth_time` claim). However many times Okta confirms the
# account, the session ends here and the user logs in again — which also bounds
# anything the status check cannot see, such as a group or email-domain gate
# that tightened after login (those are only enforced at /okta/callback).
MAX_SESSION_TTL = 90 * 24 * 3600
AUTH_CODE_TTL = 300
PENDING_TTL = 600  # how long the Okta round-trip can take before state expires

# --- refresh-time Okta user-status check (opt-in, OKTA_ADMIN_TOKEN) ---------
# With the check on, a deactivated account loses access on its next refresh, so
# the tail is one ACCESS_TTL plus at most this cache window rather than 7d — and
# a confirmed answer (live or cached) is also what lets a refresh extend the
# session (see REFRESH_TTL above).
#
# 300s is the trade between how fresh a deactivation is and how many admin-API
# calls a fleet of seven servers makes on every session refresh. Raising it
# lengthens the tail one-for-one; lowering it buys minutes and costs quota.
USER_STATUS_CACHE_TTL = 300
# Short on purpose: this sits inside a token exchange claude.ai is waiting on,
# and the failure policy is fail-open, so a slow Okta should hit the timeout and
# allow rather than hang the refresh.
USER_STATUS_TIMEOUT = 5.0
# The one-time canary that proves OKTA_ADMIN_TOKEN is actually accepted by Okta
# (GET /api/v1/users/me) rides on the first refresh, so it gets the same budget
# as the check itself: a slow Okta must not turn the first refresh of the process
# into a ten-second wait.
USER_STATUS_BOOT_TIMEOUT = 5.0
# The two Okta statuses a human can still sign in from. PASSWORD_EXPIRED is one
# of them: the account is live, Okta will make them change their password at the
# next interactive login, and killing their session for it would be a password
# policy enforced as an outage. Everything else — SUSPENDED, DEPROVISIONED,
# LOCKED_OUT, PROVISIONED, RECOVERY, STAGED, and anything Okta adds later —
# denies, because this gate is the offboarding bound and an unrecognized status
# must not silently widen it.
OKTA_LOGIN_STATUSES = frozenset({"ACTIVE", "PASSWORD_EXPIRED"})

# --- registry ---------------------------------------------------------------
# DCR is unauthenticated by design (claude.ai has to be able to register), so the
# client registry is an unbounded write primitive for anyone who can reach
# /register. Cap it and evict least-recently-used (get_client refreshes an
# entry), so a registration flood drops idle clients rather than ones in active
# use. Eviction is survivable: a dropped client re-registers on its next connect.
MAX_CLIENTS = 500
# In-flight logins (/authorize -> Okta -> /okta/callback). /authorize needs only
# a self-registered client_id, so this is an open write primitive too. TTL
# pruning alone does not bound it inside one PENDING_TTL window. The trade:
# bounded memory, at the cost that a flood can evict a real in-flight login
# (oldest first), which then fails as "invalid or expired" and is retried.
MAX_PENDING = 5000

# --- persistent client store (opt-in, MCP_CLIENT_STORE_URL) -----------------
# The registry above, written through to Postgres so a redeploy does not forget
# every registered client (see client_store.py). Every number here is sized for
# one fact: the store sits on an UNAUTHENTICATED path (/register, and the client
# lookup behind /authorize and /token) and on a tiny shared database (about 22
# connections across ten servers), so it has to be cheap to refuse.
#
# Whole-operation budget: connect, query, close. A slow database must turn into
# "not found" quickly, not into a hung /token request claude.ai is waiting on.
CLIENT_STORE_TIMEOUT = 3.0
# Concurrent store operations per process. No pool: each operation opens and
# closes its own connection, so this is also the most connections one server can
# ever hold. Past it, a lookup is "not found" and a registration is memory-only.
CLIENT_STORE_MAX_IN_FLIGHT = 2
# Unknown client_ids remembered as unknown, so replaying one does not cost a
# connection each time. Bounded both ways: a flood of distinct ids evicts the
# oldest, and an entry expires so a genuinely new row is found within a minute.
CLIENT_STORE_MISS_CACHE_SIZE = 1000
CLIENT_STORE_MISS_TTL = 60
# Rows this server has not loaded for this long are deleted on the next write.
CLIENT_STORE_IDLE_DAYS = 180
# Rows kept per server, most recently used first; the rest are deleted on the
# next write. The database twin of MAX_CLIENTS: /register is an open write
# primitive, and without a cap a registration flood is unbounded disk on a
# database ten servers share. Same trade as the in-memory cap: a flood can push
# out an idle client, which then re-registers on its next connect.
CLIENT_STORE_MAX_ROWS = 5000

# --- identity ---------------------------------------------------------------
SERVICE_CLIENT_ID = "fga-service-token"  # synthetic client_id for the static bearer
OKTA_SCOPES = "openid email profile groups"

# The static bearer is opaque, not a JWT, so it cannot carry an `aud` claim —
# and it grants MORE than a user token does (SERVICE_CLIENT_ID is unrestricted
# at the group gate, and never expires). Its audience binding is therefore
# structural: beginning with "<MCP_SERVER_SLUG>." is what stops one value being
# reused across the seven DO apps — the exact convenience move `aud` defends
# against for MCP_TOKEN_SECRET. Warned about by default, enforced at boot by
# MCP_REQUIRE_BOUND_BEARER, because the two live servers hold unprefixed values
# that socialbot also holds (see provider._require_bound_service_token).
SERVICE_TOKEN_SEPARATOR = "."

# --- token format -----------------------------------------------------------
# Carried as the `v` claim. Bump ONLY when the claim set changes incompatibly:
# an unrecognized version is answered with RFC-compliant `invalid_grant`, which
# claude.ai renders as an inline Connect card and retries, so a format change
# degrades to a one-click re-auth instead of a 500.
TOKEN_VERSION = 1

# --- error page copy --------------------------------------------------------
# Fixed lookup table. `/oauth/error` never echoes its input, so the page cannot
# be used to render attacker-chosen prose on our own origin.
ERROR_REASONS = {
    "redirect_not_allowed": (
        "This application's redirect address isn't permitted by this server. "
        "If you're setting up a connector, use the URL from the FGA runbook."
    ),
}
ERROR_REASON_FALLBACK = "This sign-in request was rejected."

# --- OAuth error responses --------------------------------------------------
# The only outcomes /okta/callback will send back to a client, with our own
# descriptions. Fixed table for the same reason as ERROR_REASONS: neither Okta's
# error string nor a denial message from the group gate is ever echoed onward.
#
# BEHAVIOR CHANGE, FLAGGED: quorum and ob3 render these on-origin as HTML
# 400/403/500. This package delivers them to the validated redirect_uri instead
# (see routes.py) — claude.ai's connector is waiting on that callback, and an
# HTML page it never fetches is a spinner. The cost is that the denial reason no
# longer reaches a page we control, so the descriptions below have to carry the
# next step themselves.
REDIRECT_ERRORS = {
    "access_denied": "Sign-in was refused. Contact FGA IT if you expect access to this server.",
    "server_error": "Sign-in could not be completed. Try connecting again.",
    # Denial-specific prose. Still ours, still fixed — the actionable half of
    # what quorum's 403 page used to show, minus anything Okta wrote.
    "account_not_permitted": (
        "Your Okta account is not permitted to use this FGA server. Ask #it-help to be "
        "added to its Okta group."
    ),
    "wrong_email_domain": (
        "This server only accepts FGA accounts. Sign in with your FGA email address."
    ),
}

# Table key -> the code that goes on the wire. Keys that are not listed send
# themselves. RFC 6749 §4.1.2.1 defines the vocabulary claude.ai parses, so the
# extra keys above are descriptions of an `access_denied`, not new codes.
REDIRECT_ERROR_CODES = {
    "account_not_permitted": "access_denied",
    "wrong_email_domain": "access_denied",
}
# What may ever appear as `error=` on the wire.
RFC6749_ERROR_CODES = frozenset({"access_denied", "server_error"})
