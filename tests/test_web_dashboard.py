# CassandraCTI - Modular Cyber Threat Intelligence Aggregator
# Copyright (C) 2025 Franck Ferman
# tests/test_web_dashboard.py
#
# End-to-end rigor for the live web dashboard, the same way test_teams.py pins
# the Teams connector: every source kind serializes with the meta the UI needs,
# every source id lands in the right category, every HTTP endpoint answers and
# enforces auth, and a live event round-trips to a browser client over SSE.
#
# These are black-box tests: the real aiohttp server runs in its own thread on
# an ephemeral loopback port and is driven with stdlib urllib, so the whole
# live path (incoming queue -> pump -> hub -> SSE) is exercised, not mocked. The
# offline guard in conftest only blocks aiohttp ClientSession (outbound), which
# these tests never use.
import asyncio
import http.client
import json
import socket
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

import yaml

import pytest

from cassandra_cti.models import Event, public_meta
from cassandra_cti.store import Store, _kind
from cassandra_cti.transports.web import WebTransport, serialize_event
from cassandra_cti.web.app import get_server
from cassandra_cti.web.page import DASHBOARD_PAGE
from pathlib import Path

NOW = datetime(2025, 6, 1, tzinfo=timezone.utc)
ISO = NOW.isoformat()
FLAG = "\U0001F1FA\U0001F1F8"  # US flag, a functional country badge


# -- Representative event per source kind -------------------------------------
# One Event built the way its real source builds it, so the matrix tests what
# actually reaches the dashboard, not a toy payload.
def ev(kind: str) -> Event:
    if kind == "ransomware":
        return Event(source="ransomware.live", title="ACME Corp by qilin",
                     url="https://www.ransomware.live/id/x", summary="leak",
                     published_at=NOW, tags=["ransomware"],
                     raw={"victim": "ACME Corp", "group_name": "qilin", "country": "US",
                          "country_display": "United States", "country_flag": FLAG,
                          "activity": "Manufacturing", "website": "acme.example",
                          "leak_url": "http://leak.onion/acme", "backend": "v2"})
    if kind == "vuln":
        return Event(source="cisa.kev", title="CVE-2025-1234: RCE",
                     url="https://nvd.nist.gov/vuln/detail/CVE-2025-1234", summary="exploited",
                     published_at=NOW, tags=["vulnerability", "kev", "ransomware"],
                     raw={"cve": "CVE-2025-1234", "vendor": "Acme", "product": "Gateway",
                          "due_date": "2025-07-01", "ransomware_use": True,
                          "required_action": "Patch", "date_added": "2025-06-01"})
    if kind == "ioc":
        return Event(source="abuse.ch", title="1.2.3.4:443 Emotet", url=None, summary="",
                     published_at=NOW, tags=["ioc", "c2", "emotet"],
                     raw={"ioc": "1.2.3.4:443", "ioc_type": "ip:port", "malware": "Emotet",
                          "country": "DE", "status": "online", "feed": "feodo", "confidence": 90})
    if kind == "redflag":
        return Event(source="red.flag.domains", title="42 new suspicious domains",
                     url="https://dl.red.flag.domains/daily/2025-06-01.txt", summary="",
                     published_at=NOW, tags=["redflag"],
                     raw={"file": "2025-06-01.txt", "count": 42, "date": "2025-06-01"})
    if kind == "rss":
        return Event(source="rss:Krebs on Security", title="A breach story",
                     url="https://krebsonsecurity.com/x", summary="details",
                     published_at=NOW, tags=["news", "must-read"],
                     raw={"link": "https://krebsonsecurity.com/x", "author": "bk"})
    if kind == "stats":
        return Event(source="ransomware.stats", title="Daily ransomware tracker", url=None,
                     summary="12 victims today", published_at=NOW, tags=["ransomware"],
                     raw={"stats": {"victims": 12}, "last_update": "2025-06-01", "day": "2025-06-01"})
    raise ValueError(kind)


KINDS = ["ransomware", "vuln", "ioc", "redflag", "rss", "stats"]


def _seed(store: Store) -> None:
    for k in KINDS:
        e = ev(k)
        store.upsert_event(f"seed-{k}", e.source, e.url, e.title, e.summary, ISO,
                           tags=e.tags, meta=public_meta(e.raw))
        store.mark_delivery(f"seed-{k}", "web-dashboard", "ok")


# -- Real-server harness (thread + ephemeral loopback socket) -----------------
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _serve(db_path: str | None = None, token: str | None = None,
           inventory: dict | None = None, llm: dict | None = None,
           config_path: str | None = None) -> tuple:
    port = _free_port()
    srv = get_server("127.0.0.1", port, token=token, db_path=db_path,
                     inventory=inventory, llm_cfg=llm, config_path=config_path)
    srv.start()
    if not srv.running:  # pragma: no cover - bind failure on a busy host
        pytest.skip("could not bind an ephemeral port")
    time.sleep(0.4)
    return srv, port


def _get(port: int, path: str, token: str | None = None, timeout: int = 5) -> tuple[int, str]:
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def _jget(port: int, path: str, token: str | None = None) -> tuple:
    st, body = _get(port, path, token)
    return st, json.loads(body)


def _post(port: int, path: str, payload: dict, token: str | None = None, timeout: int = 5) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method="POST",
                                 headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def _put(port: int, path: str, payload: dict, token: str | None = None, timeout: int = 5) -> tuple:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method="PUT",
                                 headers={"Content-Type": "application/json"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")

    def _parse(code: int, raw: str) -> tuple:
        try:
            return code, json.loads(raw)
        except ValueError:
            return code, {"error": raw}   # plain-text bodies (e.g. the 401 auth error)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return _parse(r.status, r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return _parse(e.code, e.read().decode("utf-8"))


def _sse(port: int, pusher: Callable, want: int = 1, token: str | None = None, timeout: int = 6) -> list:
    """Subscribe to /api/stream, run pusher() once subscribed, collect `want`
    data payloads. The read runs in a thread so the push can interleave."""
    got = []

    def reader() -> None:
        url = f"http://127.0.0.1:{port}/api/stream" + (f"?token={token}" if token else "")
        try:
            with urllib.request.urlopen(url, timeout=timeout) as r:
                for raw in r:
                    line = raw.decode("utf-8").rstrip("\n")
                    if line.startswith("data: "):
                        got.append(json.loads(line[6:]))
                        if len(got) >= want:
                            break
        except Exception:  # pragma: no cover - timing/network guard
            pass

    th = threading.Thread(target=reader, daemon=True)
    th.start()
    time.sleep(0.5)  # let the SSE client subscribe before we push
    pusher()
    th.join(timeout + 1)
    return got


# -- Serialization matrix: every kind keeps the meta the UI renders -----------
def test_serialize_matrix_ransomware() -> None:
    m = serialize_event(ev("ransomware"))["meta"]
    assert m["group_name"] == "qilin"
    assert m["victim"] == "ACME Corp"
    assert m["country_display"] == "United States" and m["country_flag"] == FLAG
    assert m["activity"] == "Manufacturing"
    assert m["leak_url"] == "http://leak.onion/acme"
    assert "backend" not in m  # non-whitelisted internals never reach the browser


def test_serialize_matrix_vuln() -> None:
    m = serialize_event(ev("vuln"))["meta"]
    assert m["cve"] == "CVE-2025-1234"
    assert m["vendor"] == "Acme" and m["product"] == "Gateway"
    assert m["due_date"] == "2025-07-01"
    assert m["ransomware_use"] is True
    assert "required_action" not in m and "date_added" not in m


def test_serialize_matrix_ioc() -> None:
    m = serialize_event(ev("ioc"))["meta"]
    assert m["ioc"] == "1.2.3.4:443" and m["ioc_type"] == "ip:port"
    assert m["malware"] == "Emotet" and m["status"] == "online"
    assert m["feed"] == "feodo" and m["confidence"] == 90


def test_serialize_matrix_sparse_kinds() -> None:
    # Red flags, RSS and the stats digest carry no whitelisted meta: the UI
    # renders them from title/summary/tags. Pin that intentional contract.
    assert serialize_event(ev("redflag"))["meta"] == {}
    assert serialize_event(ev("rss"))["meta"] == {}
    assert serialize_event(ev("stats"))["meta"] == {}
    assert serialize_event(ev("rss"))["tags"] == ["news", "must-read"]


# -- Category parity: server _kind() and the page's client kind() agree -------
def test_source_kind_table() -> None:
    table = {
        "ransomware.live": "ransomware",
        "ransomware.press": "ransomware",
        "ransomware.8k": "ransomware",
        "ransomware.stats": "ransomware",
        "ransomware.pro": "ransomware",
        "red.flag.domains": "redflag",
        "cisa.kev": "vuln",
        "abuse.ch": "ioc",
        "rss:Krebs on Security": "rss",
        "rss:CERT-FR Alertes": "rss",
        "something.else": "other",
    }
    for src, cat in table.items():
        assert _kind(src) == cat, f"{src} -> {_kind(src)}, expected {cat}"


def test_client_kind_discriminators_match_server() -> None:
    # The page classifies on the client with the same discriminators the store
    # uses on the server. If one side drifts, badges and counters disagree.
    for token in ('indexOf("ransomware")', 'indexOf("red.flag")', 'indexOf("redflag")',
                  'indexOf("cisa.kev")', 'indexOf("kev")', 'indexOf("abuse.ch")',
                  'indexOf("ioc")', 'indexOf("rss:")'):
        assert token in DASHBOARD_PAGE


# -- HTTP endpoints over the real server --------------------------------------
def test_index_served() -> None:
    _, port = _serve()
    st, body = _get(port, "/")
    assert st == 200
    assert "CassandraCTI" in body and "EventSource" in body


def test_api_events_history_and_filters(tmp_path: Path) -> None:
    db = str(tmp_path / "h.db")
    _seed(Store(db))
    _, port = _serve(db_path=db)

    st, all_ev = _jget(port, "/api/events?limit=100")
    assert st == 200 and len(all_ev["events"]) == 6
    assert {e["source"] for e in all_ev["events"]} == {ev(k).source for k in KINDS}

    _, one = _jget(port, "/api/events?source=cisa.kev")
    assert len(one["events"]) == 1 and one["events"][0]["meta"]["cve"] == "CVE-2025-1234"

    _, q = _jget(port, "/api/events?q=Emotet")
    assert len(q["events"]) == 1 and q["events"][0]["source"] == "abuse.ch"

    _, lim = _jget(port, "/api/events?limit=2")
    assert len(lim["events"]) == 2

    # The ransomware leak link and country badge survive the history round-trip.
    rw = next(e for e in all_ev["events"] if e["source"] == "ransomware.live")
    assert rw["meta"]["leak_url"] == "http://leak.onion/acme"
    assert rw["meta"]["country_flag"] == FLAG


def test_api_events_without_store_is_graceful() -> None:
    _, port = _serve(db_path=None)
    st, j = _jget(port, "/api/events")
    assert st == 200 and j["events"] == [] and "note" in j


def test_api_briefings_history_and_filters(tmp_path: Path) -> None:
    db = str(tmp_path / "b.db")
    store = Store(db)
    store.save_briefing_output("cve-weekly", "CVE Top 10", "1. CVE-2025-1 ...",
                               item_count=12, period_label="7d")
    store.save_briefing_output("ransomware", "Ransomware Top 10", "1. ACME by qilin ...",
                               item_count=8, period_label="24h")
    store.save_briefing_output("cve-weekly", "CVE Top 10", "newest cve brief",
                               item_count=15, period_label="7d")
    _, port = _serve(db_path=db)

    st, j = _jget(port, "/api/briefings")
    assert st == 200 and len(j["briefings"]) == 3
    assert j["briefings"][0]["body"] == "newest cve brief"          # newest first
    assert j["briefings"][0]["name"] == "cve-weekly"
    assert j["briefings"][0]["item_count"] == 15

    _, only = _jget(port, "/api/briefings?name=cve-weekly")
    assert [b["body"] for b in only["briefings"]] == ["newest cve brief", "1. CVE-2025-1 ..."]

    _, lim = _jget(port, "/api/briefings?limit=1")
    assert len(lim["briefings"]) == 1


def test_api_briefings_without_store_is_graceful() -> None:
    _, port = _serve(db_path=None)
    st, j = _jget(port, "/api/briefings")
    assert st == 200 and j["briefings"] == [] and "note" in j


def test_api_correlations_cross_source(tmp_path: Path) -> None:
    db = str(tmp_path / "c.db")
    store = Store(db)
    cve = "CVE-2026-7777"
    store.upsert_event("k", "cisa.kev", "https://nvd/7777", f"{cve}: RCE", "patch",
                       ISO, tags=["kev"], meta={"cve": cve})
    store.upsert_event("n", "rss:News", "https://n/x", f"exploit for {cve} seen", "",
                       ISO, tags=["news"], meta={})
    _, port = _serve(db_path=db)

    st, j = _jget(port, "/api/correlations")
    assert st == 200
    hit = next(c for c in j["correlations"] if c["cve"] == cve)
    assert set(hit["kinds"]) == {"vuln", "rss"} and len(hit["sources"]) == 2


def test_api_correlations_without_store_is_graceful() -> None:
    _, port = _serve(db_path=None)
    st, j = _jget(port, "/api/correlations")
    assert st == 200 and j["correlations"] == [] and "note" in j


def test_api_trends_week_over_week(tmp_path: Path) -> None:
    from datetime import datetime, timezone, timedelta
    db = str(tmp_path / "tr.db")
    store = Store(db)
    now = datetime.now(timezone.utc)
    cur = (now - timedelta(days=1)).isoformat(timespec="seconds").replace("+00:00", "Z")
    for i in range(2):
        store.upsert_event(f"g{i}", "ransomware.live", f"u/{i}", f"v{i}", "", cur,
                           meta={"group_name": "qilin", "activity": "Energy"})
    _, port = _serve(db_path=db)

    st, j = _jget(port, "/api/trends")
    assert st == 200
    groups = j["trends"]["groups"]
    assert any(g["value"] == "qilin" and g["cur"] == 2 for g in groups)
    assert any(s["value"] == "Energy" for s in j["trends"]["sectors"])


def test_api_trends_without_store_is_graceful() -> None:
    _, port = _serve(db_path=None)
    st, j = _jget(port, "/api/trends")
    assert st == 200 and j["trends"] == {} and "note" in j


def test_dashboard_page_has_analyses_tab_wired() -> None:
    # The Analyses tab exists and is wired to the /api/briefings data path
    # through renderAnalyses, rendering each brief with the escaping renderer.
    assert 'id: "analyses"' in DASHBOARD_PAGE
    assert "renderAnalyses" in DASHBOARD_PAGE
    assert "/api/briefings" in DASHBOARD_PAGE
    assert "briefCard" in DASHBOARD_PAGE
    # The Analyses tab also surfaces cross-source CVE correlations and trends.
    assert "/api/correlations" in DASHBOARD_PAGE
    assert "corrPanel" in DASHBOARD_PAGE
    assert "/api/trends" in DASHBOARD_PAGE
    assert "trendsPanel" in DASHBOARD_PAGE


def test_dashboard_page_has_inventory_management_wired() -> None:
    # The Inventory tab is edit-only (shown when inventory.editable), and is
    # wired to the GET/PUT /api/inventory data path through renderInventory and
    # saveInventory. A broken wire here would leave the management UI dead.
    assert 'id: "inventory"' in DASHBOARD_PAGE and "edit: true" in DASHBOARD_PAGE
    assert "function renderInventory" in DASHBOARD_PAGE
    assert "function saveInventory" in DASHBOARD_PAGE
    assert "function collectInventory" in DASHBOARD_PAGE
    assert '"/api/inventory"' in DASHBOARD_PAGE
    assert 'method: "PUT"' in DASHBOARD_PAGE
    # The tab stays hidden unless the server reports the inventory as editable.
    assert "t.edit && !invEditable" in DASHBOARD_PAGE


def test_api_stats_categories_and_deliveries(tmp_path: Path) -> None:
    db = str(tmp_path / "s.db")
    _seed(Store(db))
    _, port = _serve(db_path=db)

    st, s = _jget(port, "/api/stats")
    assert st == 200 and s["total"] == 6
    pc = s["per_category"]
    assert pc["ransomware"] == 2  # ransomware.live + ransomware.stats
    assert pc["vuln"] == 1 and pc["ioc"] == 1
    assert pc["redflag"] == 1 and pc["rss"] == 1
    assert s["deliveries"]["sent_ok"] == 6
    assert len(s["activity"]) == 30 and len(s["activity_hourly"]) == 24
    assert set(s["windows"].keys()) == {"24h", "7d", "30d"}
    assert s["live_clients"] == 0


def test_api_meta_inventory_and_llm() -> None:
    _, port = _serve(inventory={"enabled": True, "match_mode": "filter", "terms": ["ACME", "Gov"]},
                     llm={"enabled": False})
    st, m = _jget(port, "/api/meta")
    assert st == 200
    assert m["inventory"]["enabled"] is True
    assert m["inventory"]["mode"] == "filter"
    assert m["inventory"]["terms"] == ["ACME", "Gov"]
    assert m["llm"]["enabled"] is False


def test_api_ai_summarize_disabled_is_503() -> None:
    _, port = _serve(llm={"enabled": False})
    st, _body = _post(port, "/api/ai/summarize", {"event": {"title": "x"}})
    assert st == 503


def test_api_ai_summarize_enabled_empty_event_is_400() -> None:
    # LLM on, but an empty event is rejected before any provider is contacted.
    _, port = _serve(llm={"enabled": True, "provider": "ollama"})
    st, _body = _post(port, "/api/ai/summarize", {"event": {}})
    assert st == 400


# -- Auth matrix: a token shuts every door ------------------------------------
def test_auth_required_on_every_endpoint(tmp_path: Path) -> None:
    db = str(tmp_path / "a.db")
    _seed(Store(db))
    tok = "s3cret"
    _, port = _serve(db_path=db, token=tok, llm={"enabled": False})

    # No token: every endpoint refuses. /api/stream rejects before it streams,
    # so the GET returns promptly rather than hanging.
    for path in ("/", "/api/events", "/api/briefings", "/api/correlations", "/api/trends", "/api/stats", "/api/meta", "/api/stream"):
        st, _b = _get(port, path)
        assert st == 401, f"{path} unauth status {st}"
    st, _b = _post(port, "/api/ai/summarize", {"event": {"title": "x"}})
    assert st == 401

    # A Bearer header opens the data endpoints (not /api/stream: it would block).
    for path in ("/", "/api/events", "/api/briefings", "/api/correlations", "/api/trends", "/api/stats", "/api/meta"):
        st, _b = _get(port, path, token=tok)
        assert st == 200, f"{path} authed status {st}"

    # The ?token= query string works too, and a wrong one is still refused.
    assert _jget(port, f"/api/stats?token={tok}")[0] == 200
    assert _get(port, "/api/stats?token=wrong")[0] == 401


def test_check_auth_token_edges() -> None:
    # Unit-level edges for the constant-time token check: no crash on a
    # non-ASCII token, and malformed/empty Authorization headers are refused.
    from cassandra_cti.web.app import _check_auth

    class _Req:
        def __init__(self, auth: str | None = None, qtoken: str | None = None) -> None:
            self.headers = {} if auth is None else {"Authorization": auth}
            self.query = {} if qtoken is None else {"token": qtoken}

    tok = "s3cr3t-Token_\u00e9"  # trailing char is non-ASCII on purpose
    assert _check_auth(_Req(), None) is True                       # no token -> open
    assert _check_auth(_Req(auth=f"Bearer {tok}"), tok) is True    # correct bearer
    assert _check_auth(_Req(qtoken=tok), tok) is True              # correct ?token=
    assert _check_auth(_Req(auth="Bearer nope"), tok) is False     # wrong bearer
    assert _check_auth(_Req(qtoken="nope"), tok) is False          # wrong ?token=
    assert _check_auth(_Req(), tok) is False                       # no creds
    assert _check_auth(_Req(auth=tok), tok) is False               # missing "Bearer "
    assert _check_auth(_Req(auth="Bearer "), tok) is False         # empty bearer


# -- SSE: a published event reaches a connected client ------------------------
def test_sse_delivers_published_event() -> None:
    srv, port = _serve(db_path=None)
    got = _sse(port, lambda: srv.incoming.put(serialize_event(ev("ioc"))), want=1)
    assert got, "no event arrived over SSE"
    assert got[0]["source"] == "abuse.ch"
    assert got[0]["meta"]["ioc"] == "1.2.3.4:443"


def test_live_send_round_trips_through_web_transport(tmp_path: Path) -> None:
    srv, port = _serve(db_path=str(tmp_path / "live.db"))

    def push() -> None:
        tr = WebTransport(host="127.0.0.1", port=port)
        tr._server = srv  # reuse the already-started server
        asyncio.run(tr.send([ev("ransomware")]))

    got = _sse(port, push, want=1)
    assert got, "no event arrived over the real SSE socket"
    assert got[0]["source"] == "ransomware.live"
    assert got[0]["meta"]["group_name"] == "qilin"
    assert got[0]["meta"]["country_flag"] == FLAG


# -- The page only linkifies http(s): no click-to-run javascript: URLs --------
def test_page_guards_unsafe_link_schemes() -> None:
    assert "function safeUrl(u)" in DASHBOARD_PAGE
    assert "safeUrl(e.url)" in DASHBOARD_PAGE
    assert "safeUrl(m.leak_url)" in DASHBOARD_PAGE
    # The old unguarded href patterns must be gone.
    assert "esc(e.url)" not in DASHBOARD_PAGE
    assert "esc(m.leak_url)" not in DASHBOARD_PAGE


# -- Full pipeline: run_once routes every event to the dashboard --------------
class _FakePipelineSource:
    def __init__(self, source: str, events: list[Event]) -> None:
        self.source = source
        self._events = events

    async def fetch(self) -> list[Event]:
        return list(self._events)


def test_run_once_routes_all_events_to_dashboard(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`cassandra run --web` builds a web transport and a catch-all route. Drive
    run_once the same way, with the real WebTransport, and assert every source's
    event reaches the live dashboard and that db/inventory/llm are late-bound."""
    import cassandra_cti.main as main
    from cassandra_cti.config import RouteDef, TransportDef

    port = _free_port()
    cfg = tmp_path / "config.yaml"
    cfg.write_text(yaml.safe_dump({
        "schema_version": 1,
        "sources": {},
        "transports": {},
        "routes": [],
        "store": {"sqlite_path": "pipe.db"},
        "metrics": {"enabled": False},
        "inventory": {"enabled": True, "match_mode": "highlight", "terms": ["ACME"]},
        "llm": {"enabled": False, "provider": "auto"},
    }))

    built = {}

    class _OtherTransport:
        def __init__(self) -> None:
            self.batch_cfg = {}

        async def send(self, *a, **k) -> None:
            pass

        async def aclose(self) -> None:
            pass

    def fake_build_transport(ttype: str, params: dict) -> Any:
        if ttype == "web":
            tr = WebTransport(host="127.0.0.1", port=port)
            built["web"] = tr
            return tr
        return _OtherTransport()

    async def fake_build_sources(_cfg: dict) -> list:
        return [_FakePipelineSource("ransomware.live", [ev("ransomware")]),
                _FakePipelineSource("cisa.kev", [ev("vuln")]),
                _FakePipelineSource("abuse.ch", [ev("ioc")])]

    monkeypatch.setattr(main, "build_transport", fake_build_transport)
    monkeypatch.setattr(main, "build_sources", fake_build_sources)
    monkeypatch.delenv("CTI_DRY_RUN", raising=False)

    extra_t = [TransportDef(id="web-dashboard", type="web",
                            params={"host": "127.0.0.1", "port": port})]
    extra_r = [RouteDef(name="web-dashboard", include_regex=".", transports=["web-dashboard"])]
    asyncio.run(main.run_once(str(cfg), extra_transports=extra_t, extra_routes=extra_r))

    tr = built["web"]
    # ensure_started() bound the server; the late-binding wired db/inventory/llm.
    assert tr._server is not None and tr._server.running
    assert tr.db_path and tr.db_path.endswith("pipe.db")
    assert tr.inventory.get("enabled") is True
    assert tr.llm.get("enabled") is False
    # The catch-all route delivered every source's event to the dashboard.
    time.sleep(0.6)  # let the pump drain incoming -> hub
    seen = {item["source"] for item in list(tr._server.hub.recent)}
    assert {"ransomware.live", "cisa.kev", "abuse.ch"} <= seen


# --------------------------------------------------------------------------- #
# inventory management endpoints (GET/PUT /api/inventory)
# --------------------------------------------------------------------------- #
def _inv_cfg(tmp_path: Path, editable: bool | None = True) -> Path:
    """Write a config with an inventory block and return its path. Pass
    editable=None to omit the key entirely (exercises the default)."""
    cfg = tmp_path / "config.yaml"
    lines = ["schema_version: 1", "inventory:", "  enabled: true", "  match_mode: highlight"]
    if editable is not None:
        lines.append(f"  editable: {'true' if editable else 'false'}")
    lines += ["  terms:", "    - \"Fortinet\"", "    - { name: \"VMware\", aliases: [\"ESXi\"] }"]
    cfg.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return cfg


def _put_with_host(port: int, path: str, payload: dict, host_header: str, token: str | None = None, timeout: int = 5) -> int:
    """PUT with an explicit Host header (to exercise the cross-host guard)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    headers = {"Content-Type": "application/json", "Host": host_header}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        conn.request("PUT", path, body=json.dumps(payload), headers=headers)
        r = conn.getresponse()
        code = r.status
        r.read()
        return code
    finally:
        conn.close()


def test_api_inventory_get_returns_structured_view(tmp_path: Path) -> None:
    inv = {"enabled": True, "match_mode": "highlight", "editable": True,
           "terms": ["Fortinet", {"name": "VMware", "aliases": ["ESXi"], "enabled": False}]}
    srv, port = _serve(token="tok", inventory=inv, config_path=str(_inv_cfg(tmp_path)))
    st, data = _jget(port, "/api/inventory", token="tok")
    assert st == 200
    assert data["editable"] is True and data["can_write"] is True
    names = [it["name"] for it in data["items"]]
    assert names == ["Fortinet", "VMware"]
    vmware = data["items"][1]
    assert vmware["enabled"] is False and vmware["aliases"] == ["ESXi"]


def test_api_meta_flattens_active_terms_and_aliases(tmp_path: Path) -> None:
    inv = {"enabled": True, "match_mode": "filter", "editable": True,
           "terms": [{"name": "VMware", "aliases": ["ESXi", "vCenter"]},
                     {"name": "Citrix", "enabled": False}]}
    srv, port = _serve(token="tok", inventory=inv, config_path=str(_inv_cfg(tmp_path)))
    st, meta = _jget(port, "/api/meta", token="tok")
    assert st == 200
    # Active item plus its aliases are matched; the disabled item is excluded.
    assert meta["inventory"]["terms"] == ["VMware", "ESXi", "vCenter"]
    assert meta["inventory"]["editable"] is True
    assert meta["inventory"]["mode"] == "filter"


def test_api_inventory_put_persists_and_updates_live(tmp_path: Path) -> None:
    cfg = _inv_cfg(tmp_path)
    inv = {"enabled": True, "match_mode": "highlight", "editable": True, "terms": ["Fortinet"]}
    srv, port = _serve(token="tok", inventory=inv, config_path=str(cfg))
    payload = {"enabled": True, "match_mode": "filter",
               "items": [{"name": "Cisco", "enabled": True, "aliases": ["IOS XE"]},
                         {"name": "Ivanti", "enabled": False, "aliases": []}]}
    st, data = _put(port, "/api/inventory", payload, token="tok")
    assert st == 200, data
    assert [it["name"] for it in data["items"]] == ["Cisco", "Ivanti"]

    # Persisted to disk (comment-preserving round trip via ruamel).
    on_disk = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert on_disk["inventory"]["match_mode"] == "filter"
    assert on_disk["inventory"]["editable"] is True  # operator control untouched
    # Live in memory: /api/meta reflects the change with no restart.
    _, meta = _jget(port, "/api/meta", token="tok")
    assert meta["inventory"]["terms"] == ["Cisco", "IOS XE"]  # Ivanti disabled


def test_api_inventory_put_refused_without_editable(tmp_path: Path) -> None:
    inv = {"enabled": True, "editable": False, "terms": ["Fortinet"]}
    srv, port = _serve(token="tok", inventory=inv, config_path=str(_inv_cfg(tmp_path, editable=False)))
    st, data = _put(port, "/api/inventory", {"items": [{"name": "X"}]}, token="tok")
    assert st == 403 and "editing is disabled" in data["error"]


def test_api_inventory_put_open_when_no_token_configured(tmp_path: Path) -> None:
    # Uniform with the rest of the dashboard: no token set means the operator
    # left it open, so an editable inventory can be written without a token.
    cfg = _inv_cfg(tmp_path)
    inv = {"enabled": True, "editable": True, "terms": ["Fortinet"]}
    srv, port = _serve(token=None, inventory=inv, config_path=str(cfg))
    st, data = _put(port, "/api/inventory", {"items": [{"name": "Cisco"}]})
    assert st == 200, data
    assert [it["name"] for it in data["items"]] == ["Cisco"]


def test_api_inventory_put_requires_token_when_one_is_set(tmp_path: Path) -> None:
    # When a token IS configured it is enforced on writes, like every endpoint.
    inv = {"enabled": True, "editable": True, "terms": ["Fortinet"]}
    srv, port = _serve(token="tok", inventory=inv, config_path=str(_inv_cfg(tmp_path)))
    st, _ = _put(port, "/api/inventory", {"items": [{"name": "X"}]})  # no token sent
    assert st == 401
    st2, data = _put(port, "/api/inventory", {"items": [{"name": "X"}]}, token="tok")
    assert st2 == 200, data


def test_api_inventory_put_rejects_duplicate_names(tmp_path: Path) -> None:
    inv = {"enabled": True, "editable": True, "terms": ["Fortinet"]}
    srv, port = _serve(token="tok", inventory=inv, config_path=str(_inv_cfg(tmp_path)))
    st, data = _put(port, "/api/inventory",
                    {"items": [{"name": "Cisco"}, {"name": "cisco"}]}, token="tok")
    assert st == 400 and "duplicate" in data["error"]


def test_api_inventory_requires_auth(tmp_path: Path) -> None:
    inv = {"enabled": True, "editable": True, "terms": ["Fortinet"]}
    srv, port = _serve(token="tok", inventory=inv, config_path=str(_inv_cfg(tmp_path)))
    st, _ = _get(port, "/api/inventory")  # no token
    assert st == 401


def test_api_inventory_editable_by_default(tmp_path: Path) -> None:
    # No `editable` key anywhere: editing is on by default, and with no token the
    # dashboard is open, so a write succeeds with no opt-in at all.
    cfg = _inv_cfg(tmp_path, editable=None)
    inv = {"enabled": True, "match_mode": "highlight", "terms": ["Fortinet"]}  # no editable
    srv, port = _serve(token=None, inventory=inv, config_path=str(cfg))
    st, data = _jget(port, "/api/inventory")
    assert st == 200 and data["editable"] is True and data["can_write"] is True
    st2, data2 = _put(port, "/api/inventory", {"items": [{"name": "Cisco"}]})
    assert st2 == 200, data2
    assert [it["name"] for it in data2["items"]] == ["Cisco"]


def test_api_inventory_put_blocks_cross_host_write(tmp_path: Path) -> None:
    # DNS-rebinding guard: on a loopback bind a write whose Host header is not a
    # loopback name is refused, even with editing enabled and open (no token).
    cfg = _inv_cfg(tmp_path, editable=None)
    inv = {"enabled": True, "match_mode": "highlight", "terms": ["Fortinet"]}
    srv, port = _serve(token=None, inventory=inv, config_path=str(cfg))
    blocked = _put_with_host(port, "/api/inventory",
                             {"items": [{"name": "Evil"}]}, host_header="attacker.example")
    assert blocked == 403
    # A legitimate localhost Host still works.
    ok = _put_with_host(port, "/api/inventory",
                        {"items": [{"name": "Cisco"}]}, host_header=f"127.0.0.1:{port}")
    assert ok == 200
    # The blocked write never landed; only the legitimate one did.
    _, data = _jget(port, "/api/inventory")
    assert [it["name"] for it in data["items"]] == ["Cisco"]


def test_rebind_guard_helpers() -> None:
    from cassandra_cti.web.app import _is_loopback_bind, _host_only
    assert _is_loopback_bind("127.0.0.1") and _is_loopback_bind("localhost")
    assert _is_loopback_bind("::1") and not _is_loopback_bind("0.0.0.0")
    assert not _is_loopback_bind("192.168.1.5")
    assert _host_only("127.0.0.1:8080") == "127.0.0.1"
    assert _host_only("localhost") == "localhost"
    assert _host_only("[::1]:8080") == "::1"
    assert _host_only("attacker.example:80") == "attacker.example"


def test_run_inventory_edit_flag_overrides_editable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`cassandra run --inventory-edit` sets CTI_INVENTORY_EDIT; run_once must
    apply it over inventory.editable from config, without persisting it."""
    import cassandra_cti.main as main
    from cassandra_cti.config import RouteDef, TransportDef

    port = _free_port()
    cfg = tmp_path / "config.yaml"
    cfg.write_text(yaml.safe_dump({
        "schema_version": 1, "sources": {}, "transports": {}, "routes": [],
        "store": {"sqlite_path": "pipe.db"}, "metrics": {"enabled": False},
        # editable is false in the file; the flag should flip it on at runtime.
        "inventory": {"enabled": True, "editable": False, "terms": ["ACME"]},
        "llm": {"enabled": False},
    }))

    built = {}

    def fake_build_transport(ttype: str, params: dict) -> WebTransport:
        tr = WebTransport(host="127.0.0.1", port=port)
        built["web"] = tr
        return tr

    async def fake_build_sources(_cfg: dict) -> list:
        return []

    monkeypatch.setattr(main, "build_transport", fake_build_transport)
    monkeypatch.setattr(main, "build_sources", fake_build_sources)
    monkeypatch.delenv("CTI_DRY_RUN", raising=False)
    monkeypatch.setenv("CTI_INVENTORY_EDIT", "1")

    extra_t = [TransportDef(id="web-dashboard", type="web",
                            params={"host": "127.0.0.1", "port": port})]
    extra_r = [RouteDef(name="web-dashboard", include_regex=".", transports=["web-dashboard"])]
    asyncio.run(main.run_once(str(cfg), extra_transports=extra_t, extra_routes=extra_r))

    tr = built["web"]
    assert tr.inventory.get("editable") is True            # runtime override applied
    on_disk = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert on_disk["inventory"]["editable"] is False       # file left untouched
