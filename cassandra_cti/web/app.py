# CassandraCTI - Modular Cyber Threat Intelligence Aggregator
# Copyright (C) 2025 Franck Ferman
# web/app.py
"""Embedded read-only dashboard server.

The aiohttp server runs in a dedicated daemon thread with its own event loop
(see WebDashboardServer), because run_once is invoked via asyncio.run() per
scheduler iteration, and a server started on that loop would be torn down after
every cycle. Events cross the thread boundary through a queue.SimpleQueue, and
history is read from the SQLite store (WAL mode, so concurrent reads are safe).
"""
from __future__ import annotations
import asyncio
import hmac
import json
import logging
import queue
import threading
from collections import deque
from typing import Any, Awaitable, Callable, Dict, Optional

from aiohttp import web

from ..store import Store
from ..llm import LLM, LLMError
from ..inventory import (
    InventoryError,
    apply_to_block,
    is_editable,
    match_terms,
    normalize as inv_normalize,
    save_inventory,
    validate_items,
)
from .page import DASHBOARD_PAGE

log = logging.getLogger("cassandra-cti.web")


class DashboardHub:
    """Fan-out of live events to connected SSE clients.

    `publish` is only ever called from the web server's own event loop (the
    pump task in WebDashboardServer), so the subscriber queues need no locks.
    """

    def __init__(self, max_recent: int = 500) -> None:
        self._subscribers: set[asyncio.Queue] = set()
        self.recent: deque[Dict[str, Any]] = deque(maxlen=max_recent)

    def publish(self, item: Dict[str, Any]) -> None:
        """Record an event and fan it out to every subscriber queue."""
        self.recent.append(item)
        for q in list(self._subscribers):
            try:
                q.put_nowait(item)
            except asyncio.QueueFull:
                # Slow consumer, so drop rather than block the pipeline.
                pass

    def subscribe(self) -> asyncio.Queue:
        """Register and return a new subscriber queue."""
        q: asyncio.Queue = asyncio.Queue(maxsize=1000)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        """Drop a subscriber queue."""
        self._subscribers.discard(q)


HUB_KEY = web.AppKey("hub", DashboardHub)
TOKEN_KEY = web.AppKey("token", Optional[str])
STORE_KEY = web.AppKey("store", Optional[Store])
INVENTORY_KEY = web.AppKey("inventory", dict)
LLM_KEY = web.AppKey("llm", dict)
CONFIG_PATH_KEY = web.AppKey("config_path", Optional[str])


def _ct_eq(a: Optional[str], b: Optional[str]) -> bool:
    # Constant-time compare so the token check is not a timing oracle. Compare
    # on bytes so a non-ASCII token cannot make compare_digest raise.
    if a is None or b is None:
        return False
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _check_auth(request: web.Request, token: Optional[str]) -> bool:
    if not token:
        return True
    header = request.headers.get("Authorization", "")
    if header.startswith("Bearer ") and _ct_eq(header[len("Bearer "):], token):
        return True
    return _ct_eq(request.query.get("token"), token)


# Write methods we guard against cross-host requests. Reads keep their existing
# behavior; it is the state-changing requests that matter for DNS rebinding.
_WRITE_METHODS = ("PUT", "POST", "PATCH", "DELETE")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _is_loopback_bind(host: Optional[str]) -> bool:
    return (host or "").strip().lower() in _LOOPBACK_HOSTS


def _host_only(host_header: str) -> str:
    """The hostname from a Host header, without the port. Handles bare IPv4,
    hostnames, and bracketed IPv6 (`[::1]:8080`)."""
    h = (host_header or "").strip()
    if h.startswith("["):
        end = h.find("]")
        return h[1:end] if end != -1 else h[1:]
    if ":" in h:
        return h.rsplit(":", 1)[0]
    return h


def create_app(db_path: Optional[str], token: Optional[str], hub: DashboardHub,
               inventory: Optional[dict] = None, llm_cfg: Optional[dict] = None,
               config_path: Optional[str] = None, host: str = "127.0.0.1") -> web.Application:
    """Build the aiohttp application, its routes, and the rebind guard."""
    # DNS-rebinding guard. On a loopback bind, a malicious page can rebind its own
    # name to 127.0.0.1 and, now same-origin, issue token-less writes. Rejecting
    # writes whose Host header is not a loopback name closes that without touching
    # normal local use. A non-loopback bind is a deliberate exposure (warned about,
    # and a token is the fix), so the legitimate Host is unknown and not enforced.
    guard_hosts = _LOOPBACK_HOSTS | {(host or "").strip().lower()}
    guard_active = _is_loopback_bind(host)

    @web.middleware
    async def _rebind_guard(
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        if guard_active and request.method in _WRITE_METHODS:
            if _host_only(request.headers.get("Host", "")).lower() not in guard_hosts:
                raise web.HTTPForbidden(
                    text="host header not allowed (cross-host write blocked)")
        return await handler(request)

    app = web.Application(middlewares=[_rebind_guard])
    app[HUB_KEY] = hub
    app[TOKEN_KEY] = token
    app[STORE_KEY] = Store(db_path) if db_path else None
    app[INVENTORY_KEY] = inventory or {}
    app[LLM_KEY] = llm_cfg or {}
    app[CONFIG_PATH_KEY] = config_path

    def _inventory_payload(inv: dict) -> dict:
        # Structured view plus whether this dashboard can actually write it back.
        # Editing must be enabled in config and the server must know where the
        # config file lives. Authentication follows the dashboard's own token
        # (uniform with every other endpoint), open when no token is set and
        # required when one is, so the operator makes that call once for the surface.
        data = inv_normalize(inv)
        data["can_write"] = bool(data["editable"] and app[CONFIG_PATH_KEY])
        return data

    async def index(request: web.Request) -> web.Response:
        """Serve the dashboard HTML page."""
        if not _check_auth(request, app[TOKEN_KEY]):
            raise web.HTTPUnauthorized(text="missing or invalid token")
        return web.Response(text=DASHBOARD_PAGE, content_type="text/html")

    async def api_events(request: web.Request) -> web.Response:
        """Return recent events from the history store as JSON."""
        if not _check_auth(request, app[TOKEN_KEY]):
            raise web.HTTPUnauthorized(text="missing or invalid token")
        store: Optional[Store] = app[STORE_KEY]
        if store is None:
            return web.json_response({"events": [], "note": "no history database configured"})
        try:
            limit = min(int(request.query.get("limit", 200)), 1000)
        except ValueError:
            limit = 200
        events = store.recent_events(limit=limit,
                                     source=request.query.get("source") or None,
                                     q=request.query.get("q") or None)
        return web.json_response({"events": events})

    async def api_briefings(request: web.Request) -> web.Response:
        """Return recent briefings as JSON."""
        if not _check_auth(request, app[TOKEN_KEY]):
            raise web.HTTPUnauthorized(text="missing or invalid token")
        store: Optional[Store] = app[STORE_KEY]
        if not store:
            return web.json_response({"briefings": [], "note": "no history database configured"})
        try:
            limit = min(int(request.query.get("limit", 50)), 200)
        except (TypeError, ValueError):
            limit = 50
        briefings = store.recent_briefings(limit=limit, name=request.query.get("name") or None)
        return web.json_response({"briefings": briefings})

    async def api_correlations(request: web.Request) -> web.Response:
        """Return CVE correlations over a recent window."""
        if not _check_auth(request, app[TOKEN_KEY]):
            raise web.HTTPUnauthorized(text="missing or invalid token")
        store: Optional[Store] = app[STORE_KEY]
        if not store:
            return web.json_response({"correlations": [], "note": "no history database configured"})
        try:
            days = min(max(int(request.query.get("days", 14)), 1), 90)
        except (TypeError, ValueError):
            days = 14
        cors = store.cve_correlations(lookback_days=days)
        return web.json_response({"correlations": cors})

    async def api_trends(request: web.Request) -> web.Response:
        """Return rising groups and sectors over a recent window."""
        if not _check_auth(request, app[TOKEN_KEY]):
            raise web.HTTPUnauthorized(text="missing or invalid token")
        store: Optional[Store] = app[STORE_KEY]
        if not store:
            return web.json_response({"trends": {}, "note": "no history database configured"})
        try:
            days = min(max(int(request.query.get("days", 7)), 1), 90)
        except (TypeError, ValueError):
            days = 7
        return web.json_response({
            "days": days,
            "trends": {
                "groups": store.rising("group_name", days=days),
                "sectors": store.rising("activity", days=days),
            },
        })

    async def api_stats(request: web.Request) -> web.Response:
        """Return aggregate counts plus the live client count."""
        if not _check_auth(request, app[TOKEN_KEY]):
            raise web.HTTPUnauthorized(text="missing or invalid token")
        store: Optional[Store] = app[STORE_KEY]
        stats = store.stats() if store is not None else {"total": 0, "per_source": {}, "latest": None}
        stats["live_clients"] = len(app[HUB_KEY]._subscribers)
        return web.json_response(stats)

    async def api_stream(request: web.Request) -> web.StreamResponse:
        """Stream live events to the client over SSE."""
        if not _check_auth(request, app[TOKEN_KEY]):
            raise web.HTTPUnauthorized(text="missing or invalid token")
        resp = web.StreamResponse()
        resp.headers["Content-Type"] = "text/event-stream"
        resp.headers["Cache-Control"] = "no-cache"
        resp.headers["X-Accel-Buffering"] = "no"
        await resp.prepare(request)
        q = app[HUB_KEY].subscribe()
        try:
            await resp.write(b": connected\n\n")
            while True:
                # Heartbeat. If no event arrives within the interval, send a
                # comment ping. Writing to a client that has gone away raises,
                # which prunes the subscriber here; otherwise a closed tab
                # lingers as a phantom "live client" until the next real event.
                try:
                    item = await asyncio.wait_for(q.get(), timeout=20)
                except asyncio.TimeoutError:
                    await resp.write(b": ping\n\n")
                    continue
                await resp.write(f"data: {json.dumps(item, ensure_ascii=False)}\n\n".encode("utf-8"))
        except (ConnectionResetError, asyncio.CancelledError, RuntimeError):
            pass
        finally:
            app[HUB_KEY].unsubscribe(q)
        return resp

    async def api_meta(request: web.Request) -> web.Response:
        """Return inventory and LLM capability metadata for the page."""
        if not _check_auth(request, app[TOKEN_KEY]):
            raise web.HTTPUnauthorized(text="missing or invalid token")
        inv = app[INVENTORY_KEY] or {}
        llm_cfg = app[LLM_KEY] or {}
        meta = {
            "inventory": {
                "enabled": bool(inv.get("enabled")),
                "mode": inv.get("match_mode", "highlight"),
                "editable": is_editable(inv),
                "terms": match_terms(inv),
            },
            "llm": {"enabled": bool(llm_cfg.get("enabled"))},
        }
        if llm_cfg.get("enabled"):
            try:
                meta["llm"].update(await LLM(llm_cfg).resolve())
            except Exception as e:  # never let a probe failure break the page
                meta["llm"]["error"] = type(e).__name__
        return web.json_response(meta)

    async def api_ai_summarize(request: web.Request) -> web.Response:
        """Summarize one event with the configured LLM."""
        if not _check_auth(request, app[TOKEN_KEY]):
            raise web.HTTPUnauthorized(text="missing or invalid token")
        llm_cfg = app[LLM_KEY] or {}
        if not llm_cfg.get("enabled"):
            return web.json_response({"error": "LLM disabled. Set llm.enabled: true in config."},
                                     status=503)
        try:
            payload = await request.json()
        except Exception:
            payload = {}
        ev = payload.get("event") or {}
        if not ev.get("title") and not ev.get("summary"):
            return web.json_response({"error": "no event provided"}, status=400)
        try:
            text = await LLM(llm_cfg).summarize_event(ev)
            return web.json_response({"text": text})
        except LLMError as e:
            return web.json_response({"error": str(e)}, status=503)
        except Exception as e:
            log.warning("AI summarize failed: %s", e)
            return web.json_response({"error": f"{type(e).__name__}"}, status=502)

    async def api_inventory_get(request: web.Request) -> web.Response:
        """Return the inventory block and whether it is writable."""
        if not _check_auth(request, app[TOKEN_KEY]):
            raise web.HTTPUnauthorized(text="missing or invalid token")
        return web.json_response(_inventory_payload(app[INVENTORY_KEY] or {}))

    async def api_inventory_put(request: web.Request) -> web.Response:
        """Validate and persist an inventory edit, then reflect it live."""
        if not _check_auth(request, app[TOKEN_KEY]):
            raise web.HTTPUnauthorized(text="missing or invalid token")
        inv = app[INVENTORY_KEY]
        if inv is None:
            inv = app[INVENTORY_KEY] = {}
        # Editing is on by default; an operator locks it with editable: false.
        # Beyond that, auth is uniform with the rest of the dashboard. If a token
        # is set it is already enforced by _check_auth above; if none is set the
        # operator has deliberately left the dashboard open (same as reads). The
        # cross-host write guard (middleware) has already run by this point.
        if not is_editable(inv):
            return web.json_response(
                {"error": "inventory editing is disabled (set inventory.editable: true)"},
                status=403)
        if not app[CONFIG_PATH_KEY]:
            return web.json_response(
                {"error": "server has no config path to persist to"}, status=503)
        try:
            payload = await request.json()
        except Exception:
            return web.json_response({"error": "invalid JSON body"}, status=400)
        if not isinstance(payload, dict):
            return web.json_response({"error": "body must be a JSON object"}, status=400)
        enabled = payload.get("enabled")
        if enabled is not None:
            enabled = bool(enabled)
        mode = payload.get("match_mode")
        try:
            items = validate_items(payload.get("items"))
            # Persist first; only touch the in-memory block if the write succeeds,
            # so a failed save never leaves memory and disk disagreeing.
            save_inventory(app[CONFIG_PATH_KEY], items=items, enabled=enabled, match_mode=mode)
        except InventoryError as e:
            return web.json_response({"error": str(e)}, status=400)
        except OSError as e:
            log.warning("inventory save failed: %s", e)
            return web.json_response({"error": "could not write config file"}, status=500)
        # Reflect live so the dashboard picks it up without a restart.
        apply_to_block(inv, items=items, enabled=enabled, match_mode=mode)
        return web.json_response(_inventory_payload(inv))

    app.router.add_get("/", index)
    app.router.add_get("/api/events", api_events)
    app.router.add_get("/api/briefings", api_briefings)
    app.router.add_get("/api/correlations", api_correlations)
    app.router.add_get("/api/trends", api_trends)
    app.router.add_get("/api/stats", api_stats)
    app.router.add_get("/api/stream", api_stream)
    app.router.add_get("/api/meta", api_meta)
    app.router.add_get("/api/inventory", api_inventory_get)
    app.router.add_put("/api/inventory", api_inventory_put)
    app.router.add_post("/api/ai/summarize", api_ai_summarize)
    return app


class WebDashboardServer:
    """Runs the dashboard in a daemon thread with its own event loop."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8080,
                 token: Optional[str] = None, db_path: Optional[str] = None,
                 inventory: Optional[dict] = None, llm_cfg: Optional[dict] = None,
                 config_path: Optional[str] = None) -> None:
        self.host = host
        self.port = int(port)
        self.token = token
        self.db_path = db_path
        self.inventory = inventory or {}
        self.llm_cfg = llm_cfg or {}
        self.config_path = config_path
        self.incoming: queue.SimpleQueue = queue.SimpleQueue()
        self.hub = DashboardHub()
        self._thread: Optional[threading.Thread] = None
        self._started = threading.Event()

    @property
    def running(self) -> bool:
        """True while the server thread is alive."""
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Start the server thread once, waiting briefly for it to bind."""
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, name=f"cassandra-web-{self.port}", daemon=True)
        self._thread.start()
        # Give the loop a moment to bind so the CLI can report honestly.
        self._started.wait(timeout=5)

    def _run(self) -> None:
        asyncio.run(self._amain())

    async def _amain(self) -> None:
        app = create_app(self.db_path, self.token, self.hub,
                         inventory=self.inventory, llm_cfg=self.llm_cfg,
                         config_path=self.config_path, host=self.host)
        runner = web.AppRunner(app)
        await runner.setup()
        try:
            site = web.TCPSite(runner, self.host, self.port)
            await site.start()
        except Exception as e:
            log.error(f"Web dashboard failed to bind {self.host}:{self.port}: {e}")
            self._started.set()
            return
        log.info(f"Web dashboard listening on http://{self.host}:{self.port}")
        self._started.set()
        # Pump: move events from the thread-safe ingress queue into the hub.
        # Poll instead of `asyncio.to_thread(incoming.get)`: executor threads
        # are non-daemon and would hang the interpreter on shutdown.
        while True:
            try:
                item = self.incoming.get_nowait()
            except queue.Empty:
                await asyncio.sleep(0.2)
                continue
            self.hub.publish(item)


_SERVERS: Dict[tuple, WebDashboardServer] = {}
_SERVERS_LOCK = threading.Lock()


def get_server(host: str, port: int, token: Optional[str] = None,
               db_path: Optional[str] = None, inventory: Optional[dict] = None,
               llm_cfg: Optional[dict] = None,
               config_path: Optional[str] = None) -> WebDashboardServer:
    """One server per (host, port) for the whole process, reused across runs."""
    key = (host, int(port))
    with _SERVERS_LOCK:
        srv = _SERVERS.get(key)
        if srv is None:
            srv = WebDashboardServer(host=host, port=port, token=token, db_path=db_path,
                                     inventory=inventory, llm_cfg=llm_cfg,
                                     config_path=config_path)
            _SERVERS[key] = srv
        else:
            # Late binding: run_once resolves these after construction.
            if db_path and not srv.db_path:
                srv.db_path = db_path
            if inventory and not srv.inventory:
                srv.inventory = inventory
            if llm_cfg and not srv.llm_cfg:
                srv.llm_cfg = llm_cfg
            if config_path and not srv.config_path:
                srv.config_path = config_path
        return srv
