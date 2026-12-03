"""v1.5 — the optional persistent client registry (MCP_CLIENT_STORE_URL).

Two properties, in this order of importance:

1. Postgres can never break login. Every store failure is "not stored" or
   "not found", logged, and the in-memory path carries on exactly as before.
2. A redeploy stops forgetting clients: a registration made by one provider
   instance is found by the next one, decrypted and re-validated.

No database in CI. `FakeDB` stands in for Postgres behind a monkeypatched
`asyncpg.connect`, understanding just the statements client_store.py issues, so
the real connect-per-operation path (timeouts, concurrency, schema check) runs.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid

import asyncpg
import pytest
from conftest import (
    CLAUDE_REDIRECT,
    OTHER_SECRET,
    OTHER_SLUG,
    PHISH_REDIRECT,
    SECRET,
    SLUG,
    make_provider,
)
from mcp.server.auth.provider import RegistrationError
from mcp.shared.auth import OAuthClientInformationFull

from fga_mcp_auth import client_store
from fga_mcp_auth.client_store import ClientStore, is_sdk_client_id
from fga_mcp_auth.constants import CLIENT_STORE_MISS_CACHE_SIZE, MAX_CLIENTS

DSN_PASSWORD = "hunter2-database-password"
DSN = f"postgresql://fga:{DSN_PASSWORD}@db.example.internal:25060/mcp?sslmode=require"
DAY = 24 * 3600


class FakeDB:
    """Just enough Postgres for client_store.py. One shared table, like prod."""

    def __init__(self) -> None:
        self.rows: dict[tuple[str, str], dict] = {}
        self.has_table = False
        self.connects = 0
        self.statements: list[str] = []
        self.connect_error: BaseException | None = None
        self.schema_error: BaseException | None = None
        self.gate: asyncio.Event | None = None  # connect waits on it when set
        self.clock = time.time()
        self.closed = 0
        self.terminated = 0

    async def connect(self, dsn, **kwargs):
        assert dsn == DSN
        assert kwargs["statement_cache_size"] == 0
        self.connects += 1
        if self.gate is not None:
            await self.gate.wait()
        if self.connect_error is not None:
            raise self.connect_error
        return FakeConn(self)

    def age(self, server: str, client_id: str, days: float) -> None:
        self.rows[(server, client_id)]["last_used_at"] = self.clock - days * DAY


class FakeConn:
    def __init__(self, db: FakeDB) -> None:
        self.db = db

    def _need_table(self) -> None:
        if not self.db.has_table:
            raise asyncpg.UndefinedTableError('relation "oauth_clients" does not exist')

    async def execute(self, sql: str, *args):
        db = self.db
        verb = sql.split()[0].upper()
        db.statements.append(verb)
        if verb == "CREATE":
            if db.schema_error is not None:
                raise db.schema_error
            db.has_table = True
            return "CREATE TABLE"
        self._need_table()
        if verb == "INSERT":
            server, client_id, record = args
            db.rows.setdefault(
                (server, client_id),
                {"record": record, "created_at": db.clock, "last_used_at": db.clock},
            )
        elif verb == "UPDATE":
            server, client_id = args
            if (server, client_id) in db.rows:
                db.rows[(server, client_id)]["last_used_at"] = db.clock
        elif verb == "DELETE" and "make_interval" in sql:
            server, days = args
            for key, row in list(db.rows.items()):
                if key[0] == server and row["last_used_at"] < db.clock - days * DAY:
                    del db.rows[key]
        elif verb == "DELETE" and "OFFSET" in sql:
            server, keep = args
            mine = sorted(
                (k for k in db.rows if k[0] == server),
                key=lambda k: db.rows[k]["last_used_at"],
                reverse=True,
            )
            for key in mine[keep:]:
                del db.rows[key]
        else:
            raise AssertionError(f"unexpected statement {sql!r}")
        return "OK"

    async def fetchrow(self, sql: str, *args):
        self.db.statements.append("SELECT")
        self._need_table()
        row = self.db.rows.get(tuple(args))
        return None if row is None else {"record": row["record"]}

    async def close(self) -> None:
        self.db.closed += 1

    def terminate(self) -> None:
        self.db.terminated += 1


@pytest.fixture
def db(monkeypatch) -> FakeDB:
    fake = FakeDB()
    monkeypatch.setattr(client_store.asyncpg, "connect", fake.connect)
    return fake


def new_id() -> str:
    return str(uuid.uuid4())


def sdk_client(*redirects: str, client_id: str | None = None) -> OAuthClientInformationFull:
    """Shaped like what the SDK's RegistrationHandler builds."""
    return OAuthClientInformationFull(
        client_id=client_id or new_id(),
        client_secret="a" * 64,
        client_id_issued_at=int(time.time()),
        redirect_uris=list(redirects or (CLAUDE_REDIRECT,)),
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
        token_endpoint_auth_method="client_secret_post",
        client_name="Claude",
    )


def storing_provider(**kwargs):
    return make_provider(client_store_url=DSN, **kwargs)


def categories(caplog) -> list[str]:
    return [getattr(r, "event_category", "") for r in caplog.records]


class TestDisabledByDefault:
    def test_no_store_is_built_and_boot_says_so(self, caplog):
        with caplog.at_level(logging.INFO):
            provider = make_provider()
        assert provider._client_store is None
        assert "OAuth client store DISABLED (MCP_CLIENT_STORE_URL not set)" in caplog.text

    async def test_the_store_code_path_is_never_touched(self, monkeypatch):
        async def explode(*_a, **_k):
            raise AssertionError("asyncpg.connect called with the store disabled")

        def no_store(*_a, **_k):
            raise AssertionError("ClientStore touched with the store disabled")

        monkeypatch.setattr(client_store.asyncpg, "connect", explode)
        monkeypatch.setattr(client_store.ClientStore, "__init__", no_store)
        provider = make_provider()
        client = sdk_client()
        await provider.register_client(client)
        assert await provider.get_client(client.client_id) is client
        assert await provider.get_client(new_id()) is None

    def test_the_env_var_populates_it(self, monkeypatch):
        from fga_mcp_auth import Settings

        monkeypatch.setenv("MCP_CLIENT_STORE_URL", DSN)
        assert Settings().client_store_url_value() == DSN
        assert DSN_PASSWORD not in repr(Settings())


class TestBootLine:
    def test_enabled_is_announced_without_the_dsn(self, caplog):
        with caplog.at_level(logging.DEBUG):
            provider = storing_provider()
        assert provider._client_store is not None
        assert "OAuth client store ENABLED" in caplog.text
        assert SLUG in caplog.text
        assert DSN_PASSWORD not in caplog.text
        assert "db.example.internal" not in caplog.text

    @pytest.mark.parametrize("bad", ["mysql://u:p@h/db", "not a url", "http://[::1"])
    def test_a_non_postgres_dsn_disables_it_loudly(self, bad, caplog):
        with caplog.at_level(logging.INFO):
            provider = make_provider(client_store_url=bad)
        assert provider._client_store is None
        assert "OAuth client store DISABLED" in caplog.text
        assert bad not in caplog.text

    def test_no_slug_disables_it(self, caplog):
        with caplog.at_level(logging.INFO):
            provider = make_provider(client_store_url=DSN, slug=None)
        assert provider._client_store is None
        assert "cannot be scoped" in caplog.text


class TestSurvivesARestart:
    async def test_a_new_instance_finds_the_registration(self, db):
        before = storing_provider()
        client = sdk_client()
        await before.register_client(client)
        assert db.rows

        after = storing_provider()  # the redeploy: same config, empty memory
        found = await after.get_client(client.client_id)
        assert found is not None
        assert found.client_id == client.client_id
        assert found.client_secret == client.client_secret  # /token checks it
        assert [str(u) for u in found.redirect_uris] == [CLAUDE_REDIRECT]
        assert found.client_name == "Claude"

    async def test_a_found_client_goes_back_into_memory(self, db):
        client = sdk_client()
        await storing_provider().register_client(client)
        after = storing_provider()
        await after.get_client(client.client_id)
        connects = db.connects
        assert await after.get_client(client.client_id) is not None
        assert db.connects == connects
        assert client.client_id in after._clients

    async def test_a_memory_hit_never_asks_the_store(self, db):
        provider = storing_provider()
        client = sdk_client()
        await provider.register_client(client)
        connects = db.connects
        assert await provider.get_client(client.client_id) is client
        assert db.connects == connects

    async def test_an_lru_eviction_is_recovered_from_the_store(self, db, monkeypatch):
        monkeypatch.setattr("fga_mcp_auth.provider.MAX_CLIENTS", 2)
        provider = storing_provider()
        first = sdk_client()
        await provider.register_client(first)
        await provider.register_client(sdk_client())
        await provider.register_client(sdk_client())
        assert first.client_id not in provider._clients
        assert await provider.get_client(first.client_id) is not None
        assert len(provider._clients) == 2

    async def test_loading_updates_last_used_at(self, db):
        client = sdk_client()
        await storing_provider().register_client(client)
        db.age(SLUG, client.client_id, days=30)
        await storing_provider().get_client(client.client_id)
        assert db.rows[(SLUG, client.client_id)]["last_used_at"] == db.clock

    async def test_the_record_is_encrypted(self, db):
        client = sdk_client()
        await storing_provider().register_client(client)
        record = db.rows[(SLUG, client.client_id)]["record"]
        assert isinstance(record, bytes)
        assert client.client_secret.encode() not in record
        assert b"claude.ai" not in record
        assert b"client_secret" not in record

    async def test_the_table_is_created_once_per_process(self, db):
        provider = storing_provider()
        for _ in range(3):
            await provider.register_client(sdk_client())
        assert db.statements.count("CREATE") == 1
        assert db.closed == db.connects  # every connection closed, none pooled


class TestStoreFailuresNeverBreakLogin:
    @pytest.mark.parametrize(
        "error",
        [OSError("connection refused"), asyncpg.InvalidPasswordError("bad password")],
        ids=["unreachable", "auth"],
    )
    async def test_store_down_at_registration_still_registers(self, db, error, caplog):
        db.connect_error = error
        provider = storing_provider()
        client = sdk_client()
        with caplog.at_level(logging.WARNING):
            await provider.register_client(client)
        assert await provider.get_client(client.client_id) is client
        assert "auth.client_store.unavailable" in categories(caplog)

    async def test_store_down_at_lookup_is_not_found(self, db, caplog):
        db.connect_error = OSError("connection refused")
        with caplog.at_level(logging.WARNING):
            assert await storing_provider().get_client(new_id()) is None
        assert "auth.client_store.unavailable" in categories(caplog)

    async def test_a_store_outage_is_not_negatively_cached(self, db):
        """Recovery should be immediate, not a minute later per client."""
        client = sdk_client()
        await storing_provider().register_client(client)
        after = storing_provider()
        db.connect_error = OSError("down")
        assert await after.get_client(client.client_id) is None
        db.connect_error = None
        assert await after.get_client(client.client_id) is not None

    async def test_a_slow_store_times_out_fast(self, db):
        db.gate = asyncio.Event()  # never set: connect hangs
        provider = storing_provider()
        provider._client_store._timeout = 0.05
        started = time.monotonic()
        assert await provider.get_client(new_id()) is None
        assert time.monotonic() - started < 1
        assert provider._client_store._in_flight == 0

    async def test_a_timeout_mid_query_terminates_the_connection(self, db, monkeypatch):
        async def hang(self, *_a):
            await asyncio.sleep(10)

        monkeypatch.setattr(FakeConn, "fetchrow", hang)
        provider = storing_provider()
        provider._client_store._timeout = 0.05
        assert await provider.get_client(new_id()) is None
        assert db.terminated == 1

    async def test_a_missing_table_that_cannot_be_created_is_a_warning(self, db, caplog):
        db.schema_error = asyncpg.InsufficientPrivilegeError("permission denied for schema")
        provider = storing_provider()
        client = sdk_client()
        with caplog.at_level(logging.WARNING):
            await provider.register_client(client)
            assert await storing_provider().get_client(new_id()) is None
        assert await provider.get_client(client.client_id) is client
        assert "auth.client_store.schema" in categories(caplog)

    async def test_a_failed_connect_does_not_latch_the_schema_check(self, db):
        provider = storing_provider()
        db.connect_error = OSError("down at boot")
        await provider.register_client(sdk_client())
        db.connect_error = None
        await provider.register_client(sdk_client())
        assert db.has_table

    async def test_nothing_raises_out_of_the_store(self, db, monkeypatch):
        def boom(*_a, **_k):
            raise RuntimeError("unforeseen")

        provider = storing_provider()
        monkeypatch.setattr(ClientStore, "_decrypt", boom)
        monkeypatch.setattr(ClientStore, "_encrypt", boom)
        client = sdk_client()
        await provider.register_client(client)  # does not raise
        await storing_provider().register_client(sdk_client())
        db.rows[(SLUG, new_id())] = {"record": b"x", "last_used_at": 0}
        for key in list(db.rows):
            assert await storing_provider().get_client(key[1]) is None

    async def test_the_allowlist_still_raises_and_nothing_is_stored(self, db):
        provider = storing_provider()
        with pytest.raises(RegistrationError):
            await provider.register_client(sdk_client(PHISH_REDIRECT))
        assert db.rows == {}
        assert db.connects == 0

    async def test_logs_never_carry_the_dsn_or_the_secret(self, db, caplog):
        provider = storing_provider()
        client = sdk_client()
        with caplog.at_level(logging.DEBUG):
            await provider.register_client(client)
            db.connect_error = asyncpg.InvalidPasswordError(f"password {DSN_PASSWORD} rejected")
            await storing_provider().get_client(client.client_id)
        assert DSN_PASSWORD not in caplog.text
        assert client.client_secret not in caplog.text


class TestRowsAreValidatedBeforeTheyAreTrusted:
    async def _plant(self, db, client: OAuthClientInformationFull, *, server=SLUG, secret=SECRET):
        """Write a row the way the store would, bypassing register_client."""
        store = ClientStore(DSN, server=server, secret=secret)
        db.has_table = True
        db.rows[(SLUG, client.client_id)] = {
            "record": store._encrypt(client),
            "last_used_at": db.clock,
        }

    async def test_an_undecryptable_row_is_a_miss(self, db, caplog):
        client_id = new_id()
        db.has_table = True
        db.rows[(SLUG, client_id)] = {"record": b"\x00garbage", "last_used_at": db.clock}
        with caplog.at_level(logging.WARNING):
            assert await storing_provider().get_client(client_id) is None
        assert "auth.client_store.rejected" in categories(caplog)

    async def test_a_row_written_under_a_rotated_secret_is_a_miss(self, db):
        client = sdk_client()
        await self._plant(db, client, secret=OTHER_SECRET)
        assert await storing_provider().get_client(client.client_id) is None

    async def test_a_row_whose_redirect_is_no_longer_allowlisted_is_a_miss(self, db, caplog):
        """The allowlist tightened after this row was written."""
        client = sdk_client(PHISH_REDIRECT)
        await self._plant(db, client)
        with caplog.at_level(logging.WARNING):
            assert await storing_provider().get_client(client.client_id) is None
        assert "auth.client_store.rejected" in categories(caplog)

    async def test_another_servers_row_is_not_returned(self, db):
        """Shared table, shared secret even (which the fleet should not do):
        the server column scopes the lookup and the key differs anyway."""
        client = sdk_client()
        await storing_provider(slug=OTHER_SLUG).register_client(client)
        assert (OTHER_SLUG, client.client_id) in db.rows
        assert await storing_provider().get_client(client.client_id) is None

    async def test_another_servers_record_planted_under_this_server_is_a_miss(self, db):
        client = sdk_client()
        await self._plant(db, client, server=OTHER_SLUG)
        assert await storing_provider().get_client(client.client_id) is None

    async def test_a_record_naming_another_server_is_a_miss_even_under_this_key(self, db):
        client = sdk_client()
        store = ClientStore(DSN, server=SLUG, secret=SECRET)
        payload = {"v": 1, "server": OTHER_SLUG, "client": client.model_dump(mode="json")}
        db.has_table = True
        db.rows[(SLUG, client.client_id)] = {
            "record": store._fernet.encrypt(json.dumps(payload).encode()),
            "last_used_at": db.clock,
        }
        assert await storing_provider().get_client(client.client_id) is None

    async def test_a_record_for_a_different_client_id_is_a_miss(self, db):
        """A row copied to another id must not log in as that id."""
        victim = sdk_client()
        planted = ClientStore(DSN, server=SLUG, secret=SECRET)._encrypt(victim)
        other = new_id()
        db.has_table = True
        db.rows[(SLUG, other)] = {"record": planted, "last_used_at": db.clock}
        assert await storing_provider().get_client(other) is None

    async def test_a_rejected_row_is_not_touched(self, db):
        client = sdk_client(PHISH_REDIRECT)
        await self._plant(db, client)
        db.age(SLUG, client.client_id, days=10)
        await storing_provider().get_client(client.client_id)
        assert db.rows[(SLUG, client.client_id)]["last_used_at"] < db.clock


class TestTheUnauthenticatedPath:
    @pytest.mark.parametrize(
        "client_id",
        [
            "claude-client",
            "",
            "' OR 1=1 --",
            "../../etc/passwd",
            str(uuid.uuid4()).upper(),
            str(uuid.uuid1()),
            str(uuid.uuid4()).replace("-", ""),
            str(uuid.uuid4()) + "\n",
            "{" + str(uuid.uuid4()) + "}",
            "x" * 10_000,
        ],
        ids=lambda v: repr(v)[:24],
    )
    async def test_a_malformed_client_id_never_reaches_the_store(self, db, client_id):
        assert await storing_provider().get_client(client_id) is None
        assert db.connects == 0

    def test_the_shape_check_accepts_what_uuid4_produces(self):
        for _ in range(200):
            assert is_sdk_client_id(str(uuid.uuid4()))

    async def test_a_non_sdk_id_registered_directly_is_memory_only(self, db):
        provider = storing_provider()
        await provider.register_client(sdk_client(client_id="claude-client"))
        assert await provider.get_client("claude-client") is not None
        assert db.connects == 0

    async def test_a_repeated_unknown_id_costs_one_connection(self, db):
        provider = storing_provider()
        unknown = new_id()
        for _ in range(5):
            assert await provider.get_client(unknown) is None
        assert db.connects == 1

    async def test_the_negative_cache_expires(self, db):
        provider = storing_provider()
        unknown = new_id()
        await provider.get_client(unknown)
        provider._client_store._misses[unknown] = time.monotonic() - 1
        await provider.get_client(unknown)
        assert db.connects == 2

    async def test_the_negative_cache_is_bounded(self, db):
        provider = storing_provider()
        store = provider._client_store
        for _ in range(CLIENT_STORE_MISS_CACHE_SIZE + 50):
            store._remember_miss(new_id())
        assert len(store._misses) == CLIENT_STORE_MISS_CACHE_SIZE

    async def test_a_rejected_row_is_negatively_cached(self, db):
        client_id = new_id()
        db.has_table = True
        db.rows[(SLUG, client_id)] = {"record": b"garbage", "last_used_at": db.clock}
        provider = storing_provider()
        await provider.get_client(client_id)
        await provider.get_client(client_id)
        assert db.connects == 1

    async def test_registering_clears_a_negative_entry(self, db):
        provider = storing_provider()
        client = sdk_client()
        await provider.get_client(client.client_id)
        await provider.register_client(client)
        assert client.client_id not in provider._client_store._misses

    async def test_at_most_two_operations_run_at_once(self, db, caplog):
        db.gate = asyncio.Event()
        provider = storing_provider()
        with caplog.at_level(logging.WARNING):
            slow = [asyncio.create_task(provider.get_client(new_id())) for _ in range(2)]
            await asyncio.sleep(0)
            # The third fails fast: no queue, no third connection.
            assert await asyncio.wait_for(provider.get_client(new_id()), 0.5) is None
            assert db.connects == 2
            db.gate.set()
            assert await asyncio.gather(*slow) == [None, None]
        assert "auth.client_store.busy" in categories(caplog)
        assert provider._client_store._in_flight == 0

    async def test_a_busy_store_still_registers_in_memory(self, db):
        db.gate = asyncio.Event()
        provider = storing_provider()
        slow = [asyncio.create_task(provider.get_client(new_id())) for _ in range(2)]
        await asyncio.sleep(0)
        client = sdk_client()
        await asyncio.wait_for(provider.register_client(client), 0.5)
        assert await provider.get_client(client.client_id) is client
        db.gate.set()
        await asyncio.gather(*slow)

    async def test_a_busy_lookup_is_not_negatively_cached(self, db):
        db.gate = asyncio.Event()
        provider = storing_provider()
        slow = [asyncio.create_task(provider.get_client(new_id())) for _ in range(2)]
        await asyncio.sleep(0)
        busy = new_id()
        await provider.get_client(busy)
        db.gate.set()
        await asyncio.gather(*slow)
        assert busy not in provider._client_store._misses


class TestHousekeeping:
    async def test_idle_rows_of_this_server_are_pruned_on_write(self, db):
        old, recent, theirs = sdk_client(), sdk_client(), sdk_client()
        await storing_provider().register_client(old)
        await storing_provider().register_client(recent)
        await storing_provider(slug=OTHER_SLUG).register_client(theirs)
        db.age(SLUG, old.client_id, days=181)
        db.age(SLUG, recent.client_id, days=179)
        db.age(OTHER_SLUG, theirs.client_id, days=400)
        await storing_provider().register_client(sdk_client())
        assert (SLUG, old.client_id) not in db.rows
        assert (SLUG, recent.client_id) in db.rows
        assert (OTHER_SLUG, theirs.client_id) in db.rows  # not ours to prune

    async def test_rows_past_the_cap_are_pruned_least_recently_used_first(self, db, monkeypatch):
        monkeypatch.setattr(client_store, "CLIENT_STORE_MAX_ROWS", 3)
        provider = storing_provider()
        clients = [sdk_client() for _ in range(5)]
        for age, client in zip([5, 4, 3, 2, 1], clients, strict=True):
            await provider.register_client(client)
            db.age(SLUG, client.client_id, days=age)
        await provider.register_client(sdk_client())
        kept = {cid for (server, cid) in db.rows if server == SLUG}
        assert len(kept) == 3
        assert clients[0].client_id not in kept and clients[1].client_id not in kept

    async def test_a_failed_prune_does_not_fail_the_write(self, db, monkeypatch, caplog):
        real = FakeConn.execute

        async def no_delete(self, sql, *args):
            if sql.startswith("DELETE"):
                raise asyncpg.InsufficientPrivilegeError("no DELETE")
            return await real(self, sql, *args)

        monkeypatch.setattr(FakeConn, "execute", no_delete)
        client = sdk_client()
        assert await storing_provider()._client_store.save(client) is True
        assert (SLUG, client.client_id) in db.rows


class TestThroughTheSdk:
    """The shape check against the SDK actually installed: register through the
    SDK's own /register handler, restart, and look the client up again."""

    async def test_an_sdk_registered_client_survives_a_restart(self, db):
        from mcp.server.auth.handlers.register import RegistrationHandler
        from mcp.server.auth.settings import ClientRegistrationOptions
        from starlette.applications import Starlette
        from starlette.routing import Route
        from starlette.testclient import TestClient

        provider = storing_provider()
        handler = RegistrationHandler(provider, ClientRegistrationOptions(enabled=True))
        app = Starlette(routes=[Route("/register", handler.handle, methods=["POST"])])
        resp = await asyncio.to_thread(
            TestClient(app).post,
            "/register",
            json={
                "redirect_uris": [CLAUDE_REDIRECT],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "client_name": "Claude",
            },
        )
        assert resp.status_code == 201, resp.text
        client_id = resp.json()["client_id"]
        assert is_sdk_client_id(client_id)

        after = storing_provider()
        found = await after.get_client(client_id)
        assert found is not None
        assert found.client_secret == resp.json()["client_secret"]


def test_max_clients_is_unchanged():
    assert MAX_CLIENTS == 500
