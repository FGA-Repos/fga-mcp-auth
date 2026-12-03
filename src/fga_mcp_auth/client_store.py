"""Optional persistent OAuth client registry: a redeploy stops logging everyone out.

Tokens are stateless, so a restart cannot invalidate them — but the clients
those tokens were issued to are dynamically registered (DCR) and lived only in
the provider's in-memory registry. After a restart the SDK looks the client up
at the next `/token` call, finds nothing, answers `invalid_client`, and every
connected staff member reconnects. On DO App Platform that is every push.

This module writes each registration through to Postgres and reads a miss back
from it. The in-memory LRU stays the first-level cache; Postgres is only asked
when memory does not know the client. Opt-in (MCP_CLIENT_STORE_URL): unset, no
object from this module exists and the provider is the pre-v1.5 code path.

## Postgres must never be able to break login

The store is an optimization of something that already works without it, so
every failure — unreachable, slow, full, a missing table, a row we cannot read —
is a WARNING and the answer "not stored" / "not found". The worst case of a
broken store is the pre-v1.5 behavior: a reconnect after a redeploy. Nothing
here raises out of `load` or `save`.

## It sits on an unauthenticated path

`/register` is open by design (claude.ai has to register), and `get_client`
runs on `/authorize` and `/token` for whatever `client_id` a stranger sends. So
a lookup is cheap to refuse before it is ever a connection:

  * only ids shaped like the SDK's own reach the database (`is_sdk_client_id`);
  * a recently-unknown id is answered from a small bounded negative cache;
  * at most CLIENT_STORE_MAX_IN_FLIGHT operations run at once per process, and
    the next one is "not found" immediately rather than queued;
  * every operation is bounded by CLIENT_STORE_TIMEOUT end to end.

No pool, on purpose: the database is about 22 connections shared by ten
servers, and a pool per server would hold connections to save latency on an
operation that happens roughly once per user per redeploy.

## What a row is, and why it is encrypted

One row per (server, client_id). The record is the whole client registration
— including the `client_secret` the SDK checks at `/token` — so it is encrypted
with Fernet under a key derived (HKDF-SHA256) from MCP_TOKEN_SECRET with a
label naming this purpose and this server. Someone with read access to the
database therefore learns which client ids exist and nothing else, and a row
cannot be replayed into another server: different server, different key, and
the decrypted record must name this server and this client_id as well.

A row is re-checked against the redirect allowlist after decrypting, because
the allowlist can tighten between releases and a row written under the old one
must not resurrect a callback the new one refuses.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import re
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from typing import Any

import asyncpg
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from mcp.shared.auth import OAuthClientInformationFull

from .constants import (
    CLIENT_STORE_IDLE_DAYS,
    CLIENT_STORE_MAX_IN_FLIGHT,
    CLIENT_STORE_MAX_ROWS,
    CLIENT_STORE_MISS_CACHE_SIZE,
    CLIENT_STORE_MISS_TTL,
    CLIENT_STORE_TIMEOUT,
)
from .redirects import is_allowed_redirect

logger = logging.getLogger(__name__)

# The shape of every client_id the MCP SDK mints: `str(uuid4())` in
# RegistrationHandler.handle (mcp/server/auth/handlers/register.py), identical
# on 1.26.0, 1.29.1 and 2.1.0 — lowercase, hyphenated, version nibble 4, RFC
# 4122 variant. Anything else was never registered through /register, so it
# cannot be in the store and is not worth a connection to find out.
_SDK_CLIENT_ID = re.compile(
    r"\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z"
)

# Format of the encrypted record. Bump on an incompatible change; an unknown
# version is a miss, so the client simply registers again.
_RECORD_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS oauth_clients (
    server       text        NOT NULL,
    client_id    text        NOT NULL,
    record       bytea       NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server, client_id)
)
"""
# DO NOTHING, not an update: client_ids are fresh UUIDs, so a conflict is never
# a legitimate re-registration, and nothing on an unauthenticated path should be
# able to overwrite an existing row.
_INSERT = (
    "INSERT INTO oauth_clients (server, client_id, record) VALUES ($1, $2, $3) "
    "ON CONFLICT (server, client_id) DO NOTHING"
)
_SELECT = "SELECT record FROM oauth_clients WHERE server = $1 AND client_id = $2"
_TOUCH = "UPDATE oauth_clients SET last_used_at = now() WHERE server = $1 AND client_id = $2"
_PRUNE_IDLE = (
    "DELETE FROM oauth_clients "
    "WHERE server = $1 AND last_used_at < now() - make_interval(days => $2)"
)
_PRUNE_EXCESS = (
    "DELETE FROM oauth_clients WHERE server = $1 AND client_id IN ("
    "SELECT client_id FROM oauth_clients WHERE server = $1 "
    "ORDER BY last_used_at DESC OFFSET $2)"
)

_FAILED = object()  # sentinel: the store could not be asked (distinct from "no row")


def is_sdk_client_id(client_id: object) -> bool:
    """True only for a client_id the MCP SDK could have generated."""
    return isinstance(client_id, str) and _SDK_CLIENT_ID.match(client_id) is not None


def store_key(secret: str, server: str) -> bytes:
    """The Fernet key for this server's rows, derived from MCP_TOKEN_SECRET.

    HKDF with a purpose label, so the signing key itself never encrypts
    anything and a key recovered from this purpose says nothing about token
    signing. The server slug is in the label too: even two servers sharing one
    MCP_TOKEN_SECRET (which they should not) derive different keys.
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"fga-mcp-auth/client-store/v1/" + server.encode(),
    )
    return base64.urlsafe_b64encode(hkdf.derive(secret.encode()))


Connect = Callable[..., Awaitable[Any]]


class ClientStore:
    """Write-through Postgres registry for DCR clients. Never raises."""

    def __init__(
        self,
        dsn: str,
        *,
        server: str,
        secret: str,
        connect: Connect | None = None,
        timeout: float = CLIENT_STORE_TIMEOUT,
        max_in_flight: int = CLIENT_STORE_MAX_IN_FLIGHT,
    ) -> None:
        self._dsn = dsn
        self._server = server
        self._fernet = Fernet(store_key(secret, server))
        # Injectable for tests. Looked up at call time otherwise, so a
        # monkeypatched asyncpg.connect is what actually runs.
        self._connect = connect
        self._timeout = timeout
        self._max_in_flight = max_in_flight
        # shortcut: a plain counter, not a semaphore. The check and the
        # increment have no await between them, so on one event loop they are
        # atomic; fail-fast needs no queue. Per-loop semaphores are the upgrade
        # if a consumer ever runs the provider across loops.
        self._in_flight = 0
        # Set once CREATE TABLE has run on a live connection (whatever it said).
        # Not set when the connection itself failed, so an outage at boot does
        # not leave a fresh database without its table for the life of the process.
        self._schema_checked = False
        # client_id -> monotonic deadline. Definitive misses only (no row, or a
        # row we refused); an outage is not cached, so recovery is immediate.
        self._misses: OrderedDict[str, float] = OrderedDict()

    # --- public: never raise ------------------------------------------------

    async def load(self, client_id: str) -> OAuthClientInformationFull | None:
        """The stored, decrypted, re-validated client, or None. Never raises."""
        try:
            if not is_sdk_client_id(client_id):
                return None
            if self._recently_missed(client_id):
                return None
            result = await self._run("lookup", lambda conn: self._load(conn, client_id))
            if result is _FAILED:
                return None
            if result is None:
                self._remember_miss(client_id)
            return result
        except Exception as exc:  # noqa: BLE001 - the contract is "never raises"
            self._warn("auth.client_store.unavailable", "lookup", exc)
            return None

    async def save(self, client: OAuthClientInformationFull) -> bool:
        """Write a registration. True if stored; False (logged) otherwise."""
        try:
            client_id = client.client_id
            if not is_sdk_client_id(client_id):
                # Not reachable through /register (the SDK mints the id). A
                # direct caller's custom id could never be looked up again, so
                # storing it would only be dead weight.
                return False
            self._misses.pop(client_id, None)
            record = self._encrypt(client)
            result = await self._run(
                "registration", lambda conn: self._save(conn, client_id, record)
            )
            return result is True
        except Exception as exc:  # noqa: BLE001
            self._warn("auth.client_store.unavailable", "registration", exc)
            return False

    # --- one bounded operation --------------------------------------------

    async def _run(self, what: str, op: Callable[[Any], Awaitable[Any]]) -> Any:
        if self._in_flight >= self._max_in_flight:
            logger.warning(
                "OAuth client store busy (%d operations in flight); skipping the %s",
                self._in_flight,
                what,
                extra={"event_category": "auth.client_store.busy", "server": self._server},
            )
            return _FAILED
        self._in_flight += 1
        try:
            async with asyncio.timeout(self._timeout):
                connect = self._connect or asyncpg.connect
                conn = await connect(
                    self._dsn,
                    timeout=self._timeout,
                    command_timeout=self._timeout,
                    # One statement per connection lifetime, so a statement
                    # cache buys nothing — and named prepared statements break
                    # behind a PgBouncer pool in transaction mode, which is what
                    # a DO managed-database "connection pool" is.
                    statement_cache_size=0,
                )
                try:
                    await self._ensure_schema(conn)
                    result = await op(conn)
                except BaseException:
                    # Abrupt, synchronous: a graceful close() can itself hang on
                    # the connection that just failed or timed out.
                    conn.terminate()
                    raise
                try:
                    await conn.close()
                except Exception:  # noqa: BLE001 - the work is done; don't lose it
                    conn.terminate()
                return result
        except Exception as exc:  # noqa: BLE001 - TimeoutError, OSError, asyncpg.*
            self._warn("auth.client_store.unavailable", what, exc)
            return _FAILED
        finally:
            self._in_flight -= 1

    async def _ensure_schema(self, conn: Any) -> None:
        if self._schema_checked:
            return
        try:
            await conn.execute(_SCHEMA)
        except asyncpg.PostgresError as exc:
            # The server answered and said no (no CREATE privilege, a race with
            # another server creating it at the same moment). Not fatal: the
            # table may exist anyway, and the statement that needs it will say.
            self._warn("auth.client_store.schema", "schema check", exc)
        self._schema_checked = True

    # --- operations ---------------------------------------------------------

    async def _save(self, conn: Any, client_id: str, record: bytes) -> bool:
        await conn.execute(_INSERT, self._server, client_id, record)
        try:
            # Opportunistic housekeeping, this server's rows only. A failure here
            # does not un-store the row that was just written.
            await conn.execute(_PRUNE_IDLE, self._server, CLIENT_STORE_IDLE_DAYS)
            await conn.execute(_PRUNE_EXCESS, self._server, CLIENT_STORE_MAX_ROWS)
        except asyncpg.PostgresError as exc:
            self._warn("auth.client_store.unavailable", "prune", exc)
        return True

    async def _load(self, conn: Any, client_id: str) -> OAuthClientInformationFull | None:
        row = await conn.fetchrow(_SELECT, self._server, client_id)
        if row is None:
            return None
        client = self._decrypt(row["record"], client_id)
        if client is None:
            return None
        try:
            await conn.execute(_TOUCH, self._server, client_id)
        except asyncpg.PostgresError as exc:
            # The client is good; failing to bump its timestamp only brings the
            # idle prune forward. Not a reason to send the user to reconnect.
            self._warn("auth.client_store.unavailable", "last_used_at update", exc)
        return client

    # --- the record ---------------------------------------------------------

    def _encrypt(self, client: OAuthClientInformationFull) -> bytes:
        payload = {
            "v": _RECORD_VERSION,
            "server": self._server,
            "client": client.model_dump(mode="json", exclude_none=True),
        }
        return self._fernet.encrypt(json.dumps(payload, separators=(",", ":")).encode())

    def _decrypt(self, record: Any, client_id: str) -> OAuthClientInformationFull | None:
        """A row becomes a client only if every check passes. Each refusal is a
        miss, logged by reason; the record itself is never logged."""
        try:
            payload = json.loads(self._fernet.decrypt(bytes(record)))
        except (InvalidToken, TypeError, ValueError):
            # Wrong key (MCP_TOKEN_SECRET rotated, or another server's row
            # somehow under this server's name), or not a Fernet token at all.
            self._refuse(client_id, "record does not decrypt under this server's key")
            return None
        if not isinstance(payload, dict) or payload.get("v") != _RECORD_VERSION:
            self._refuse(client_id, "unrecognized record format")
            return None
        if payload.get("server") != self._server:
            self._refuse(client_id, "record belongs to another server")
            return None
        try:
            client = OAuthClientInformationFull.model_validate(payload.get("client"))
        except ValueError:  # pydantic.ValidationError is a ValueError
            self._refuse(client_id, "record is not a valid client registration")
            return None
        if client.client_id != client_id:
            self._refuse(client_id, "record is for a different client_id")
            return None
        # Same predicate, same loop as register_client: the allowlist may have
        # tightened since this row was written.
        for uri in client.redirect_uris or []:
            if not is_allowed_redirect(str(uri)):
                self._refuse(client_id, "a stored redirect URI is no longer allowlisted")
                return None
        return client

    # --- negative cache -------------------------------------------------------

    def _recently_missed(self, client_id: str) -> bool:
        deadline = self._misses.get(client_id)
        if deadline is None:
            return False
        if deadline > time.monotonic():
            return True
        self._misses.pop(client_id, None)
        return False

    def _remember_miss(self, client_id: str) -> None:
        self._misses[client_id] = time.monotonic() + CLIENT_STORE_MISS_TTL
        self._misses.move_to_end(client_id)
        while len(self._misses) > CLIENT_STORE_MISS_CACHE_SIZE:
            self._misses.popitem(last=False)

    # --- logging --------------------------------------------------------------

    def _refuse(self, client_id: str, reason: str) -> None:
        logger.warning(
            "Ignored a stored OAuth client (%s)",
            reason,
            extra={
                "client_id": client_id,
                "reason": reason,
                "event_category": "auth.client_store.rejected",
                "server": self._server,
            },
        )

    def _warn(self, category: str, what: str, exc: BaseException) -> None:
        """Exception TYPE (and SQLSTATE), never its message: asyncpg's connection
        errors can echo host, user and database from the DSN."""
        reason = type(exc).__name__
        sqlstate = getattr(exc, "sqlstate", None)
        if isinstance(sqlstate, str):
            reason = f"{reason} (SQLSTATE {sqlstate})"
        logger.warning(
            "OAuth client store unavailable for the %s (%s); continuing without it",
            what,
            reason,
            extra={"event_category": category, "reason": reason, "server": self._server},
        )
