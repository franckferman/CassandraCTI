"""Briefings core, offline (fake LLM, fake transport, real SQLite store)."""
import asyncio
from datetime import datetime, timedelta, timezone

from cassandra_cti.briefings import (
    parse_schedule, schedule_label, matches, run_briefings,
)
from cassandra_cti.config import BriefingDef
from cassandra_cti.store import Store
from cassandra_cti.util import make_event_id
from pathlib import Path


class FakeLLM:
    def __init__(self, text: str = "PRIORITISED BRIEF") -> None:
        self.text = text
        self.calls = 0

    async def complete(self, prompt: str, system: str | None = None) -> str:
        self.calls += 1
        self.last_prompt = prompt
        self.last_system = system
        return self.text


class Rec:
    def __init__(self) -> None:
        self.sent = []

    async def send(self, chunk: list, title: str | None = None, template_text: str | None = None) -> None:
        self.sent.append({"chunk": list(chunk), "title": title, "template_text": template_text})

    async def aclose(self) -> None:
        pass


def _store(tmp_path: Path, sources: list[str]) -> Store:
    st = Store(str(tmp_path / "b.db"))
    for i, src in enumerate(sources):
        url = f"https://x/{src}/{i}"
        st.upsert_event(make_event_id(src, url, f"t{i}"), src, url, f"t{i}",
                        "summary", None, tags=["vulnerability"] if src == "cisa.kev" else ["news"],
                        meta={"cve": f"CVE-{i}"} if src == "cisa.kev" else {})
    return st


def _brief(**kw) -> BriefingDef:
    kw.setdefault("name", "vuln-brief")
    kw.setdefault("transports", ["d1"])
    kw.setdefault("include_sources", ["cisa.kev"])
    return BriefingDef(**kw)


class _S:
    def __init__(self, briefings: list, llm: dict | None = None) -> None:
        self.briefings = briefings
        self.llm = llm or {}


# --------------------------------------------------------------------------- #
def test_parse_schedule_and_label() -> None:
    assert parse_schedule("6h").total_seconds() == 6 * 3600
    assert parse_schedule("30m").total_seconds() == 1800
    assert parse_schedule("2d").total_seconds() == 2 * 86400
    assert parse_schedule("garbage").total_seconds() == 24 * 3600
    assert schedule_label("24h") == "1d"
    assert schedule_label("90m") == "90m"


def test_matches_or_semantics_and_catchall() -> None:
    b = _brief(include_sources=["cisa.kev"], include_tags=["cert"], include_regex=None)
    assert matches(b, {"source": "cisa.kev", "tags": [], "title": "x"})
    assert matches(b, {"source": "rss:X", "tags": ["cert"], "title": "x"})
    assert not matches(b, {"source": "rss:X", "tags": ["news"], "title": "x"})
    catchall = _brief(include_sources=None, include_tags=None, include_regex=None)
    assert matches(catchall, {"source": "anything", "tags": [], "title": "x"})


def test_matches_include_terms_over_title_summary_meta() -> None:
    b = _brief(include_sources=None, include_tags=None, include_terms=["Credit Agricole"])
    assert matches(b, {"source": "rss:X", "title": "Crédit Agricole piraté", "tags": [], "meta": {}})
    assert matches(b, {"source": "rss:X", "title": "breach", "summary": "victim credit agricole", "tags": [], "meta": {}})
    assert matches(b, {"source": "ransomware.live", "title": "v by g", "tags": [], "meta": {"victim": "Credit Agricole SA"}})
    assert not matches(b, {"source": "rss:X", "title": "unrelated", "tags": [], "meta": {}})
    # a briefing with ONLY include_terms must not become a catch-all
    assert not matches(b, {"source": "x", "title": "nothing", "summary": "", "tags": [], "meta": {}})


def test_sends_when_due(tmp_path: Path) -> None:
    st = _store(tmp_path, ["cisa.kev", "cisa.kev", "rss:News"])
    llm, rec = FakeLLM(), Rec()
    n = asyncio.run(run_briefings(_S([_brief(min_items=1)]), st,
                                  {"d1": rec}, dry=False, llm=llm))
    assert n == 1
    assert llm.calls == 1
    assert len(rec.sent) == 1
    ev = rec.sent[0]["chunk"][0]
    assert ev.summary == "PRIORITISED BRIEF"
    assert "Briefing" in rec.sent[0]["title"]
    # only the 2 cisa.kev events were fed to the LLM, not the rss one
    assert st.briefing_last_sent("vuln-brief") is not None


def test_top_n_uses_ranked_system_prompt(tmp_path: Path) -> None:
    st = _store(tmp_path, ["cisa.kev", "cisa.kev"])
    llm, rec = FakeLLM(), Rec()
    asyncio.run(run_briefings(_S([_brief(min_items=1, top_n=10)]), st, {"d1": rec}, llm=llm))
    assert "Top 10" in llm.last_system


def test_default_uses_narrative_prompt(tmp_path: Path) -> None:
    st = _store(tmp_path, ["cisa.kev"])
    llm, rec = FakeLLM(), Rec()
    asyncio.run(run_briefings(_S([_brief(min_items=1)]), st, {"d1": rec}, llm=llm))
    assert "2-4 most important" in llm.last_system


def test_skips_when_not_due(tmp_path: Path) -> None:
    st = _store(tmp_path, ["cisa.kev", "cisa.kev"])
    st.mark_briefing_sent("vuln-brief",
                          datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"))
    llm, rec = FakeLLM(), Rec()
    n = asyncio.run(run_briefings(_S([_brief(schedule="24h")]), st, {"d1": rec}, llm=llm))
    assert n == 0 and llm.calls == 0 and rec.sent == []


def test_skips_below_min_items(tmp_path: Path) -> None:
    st = _store(tmp_path, ["cisa.kev", "cisa.kev"])
    llm, rec = FakeLLM(), Rec()
    n = asyncio.run(run_briefings(_S([_brief(min_items=5)]), st, {"d1": rec}, llm=llm))
    assert n == 0 and llm.calls == 0 and rec.sent == []


def test_force_bypasses_schedule_and_min(tmp_path: Path) -> None:
    st = _store(tmp_path, ["cisa.kev"])
    # Marked sent an hour ago, not "now", so the window [last_sent, now] reliably
    # contains the event _store just inserted. With "now" the window was [now,
    # now+1s] and the event, inserted a fraction of a second earlier, fell outside
    # it whenever the two straddled a second boundary - a race that passed locally
    # and failed in CI once forcing stopped covering an empty window. Force still
    # bypasses the schedule and min_items; it does not invent events to rank.
    st.mark_briefing_sent("vuln-brief",
                          (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(timespec="seconds").replace("+00:00", "Z"))
    llm, rec = FakeLLM(), Rec()
    n = asyncio.run(run_briefings(_S([_brief(min_items=9)]), st, {"d1": rec},
                                  llm=llm, force_all=True))
    assert n == 1 and llm.calls == 1 and len(rec.sent) == 1


def test_briefing_renders_through_real_transport_template(tmp_path: Path) -> None:
    """End-to-end (minus the LLM network call): the LLM text must survive
    rendering through a real transport's briefing template into the message body."""
    from cassandra_cti.transports.discord import DiscordTransport
    from cassandra_cti.transports.telegram import TelegramTransport
    from cassandra_cti.models import Event
    brief = "Overview: two exploited CVEs.\nPriorities:\nAcme VPN RCE - https://nvd.nist.gov/vuln/detail/CVE-2026-1"
    ev = Event(source="daily-brief", title="Briefing: daily (2 items)", summary=brief, tags=["briefing"])

    md = open("templates/briefing_default.j2", encoding="utf-8").read()
    ttl, body = DiscordTransport(webhook_url="http://x/h")._render(
        [ev], title=ev.title, template_text=md)
    assert "Priorities" in body and "nvd.nist.gov" in body
    assert "Briefing: daily" in ttl

    tg = open("templates/briefing_telegram.j2", encoding="utf-8").read()
    tbody = TelegramTransport(bot_token="1:AA", chat_id="@c")._render(
        [ev], title=ev.title, template_text=tg)   # telegram returns the rendered text
    assert "nvd.nist.gov" in tbody          # URL preserved (Telegram auto-links plain URLs)


def test_dry_run_calls_no_llm_and_marks_nothing(tmp_path: Path) -> None:
    st = _store(tmp_path, ["cisa.kev", "cisa.kev"])
    llm, rec = FakeLLM(), Rec()
    n = asyncio.run(run_briefings(_S([_brief(min_items=1)]), st, {"d1": rec},
                                  dry=True, llm=llm))
    assert n == 1                      # would send
    assert llm.calls == 0              # but no LLM call
    assert rec.sent == []              # and no delivery
    assert st.briefing_last_sent("vuln-brief") is None   # and no state change


def test_persists_output_for_dashboard(tmp_path: Path) -> None:
    # A generated briefing is saved so the web dashboard can show it.
    st = _store(tmp_path, ["cisa.kev", "cisa.kev", "rss:news"])
    llm, rec = FakeLLM(text="RANKED TOP 10"), Rec()
    n = asyncio.run(run_briefings(_S([_brief(min_items=1, top_n=10)]), st, {"d1": rec}, llm=llm))
    assert n == 1
    rows = st.recent_briefings()
    assert len(rows) == 1
    row = rows[0]
    assert row["name"] == "vuln-brief"
    assert row["body"] == "RANKED TOP 10"
    assert row["item_count"] == 2          # only the 2 cisa.kev events matched
    assert row["title"]
    assert row["created_at"]


def test_dry_run_does_not_persist_output(tmp_path: Path) -> None:
    # Dry-run never calls the LLM, so there is nothing to persist.
    st = _store(tmp_path, ["cisa.kev"])
    llm, rec = FakeLLM(), Rec()
    asyncio.run(run_briefings(_S([_brief(min_items=1)]), st, {"d1": rec}, llm=llm, dry=True))
    assert st.recent_briefings() == []


def test_dashboard_only_briefing_persists_and_marks_sent(tmp_path: Path) -> None:
    # No external transport: the briefing is produced for the dashboard only,
    # persisted and marked sent so it follows its schedule (no regenerate loop).
    st = _store(tmp_path, ["cisa.kev", "cisa.kev"])
    llm = FakeLLM(text="DASHBOARD BRIEF")
    n = asyncio.run(run_briefings(_S([_brief(min_items=1, top_n=10, transports=[])]), st, {}, llm=llm))
    assert n == 1
    rows = st.recent_briefings()
    assert len(rows) == 1 and rows[0]["body"] == "DASHBOARD BRIEF"
    assert st.briefing_last_sent("vuln-brief")      # marked -> will not regenerate next cycle


def test_failed_delivery_is_not_persisted_and_retries(tmp_path: Path) -> None:
    # A briefing with a transport that fails is neither persisted nor marked, so
    # it retries next cycle instead of leaving a stale copy on the dashboard.
    st = _store(tmp_path, ["cisa.kev"])

    class Boom:
        async def send(self, *a, **k) -> None:
            raise RuntimeError("transport down")

        async def aclose(self) -> None:
            pass

    n = asyncio.run(run_briefings(_S([_brief(min_items=1)]), st, {"d1": Boom()}, llm=FakeLLM()))
    assert n == 0
    assert st.recent_briefings() == []
    assert st.briefing_last_sent("vuln-brief") is None


def test_llm_failure_skips_briefing_without_crashing(tmp_path: Path) -> None:
    # A failing LLM (e.g. a timing-out local Ollama) must skip that briefing,
    # not crash the whole run: the LLM layer raises LLMError and run_briefings
    # catches it. Nothing is persisted or delivered for the skipped brief.
    from cassandra_cti.llm import LLMError
    st = _store(tmp_path, ["cisa.kev"])

    class FailLLM:
        async def complete(self, prompt: str, system: str | None = None) -> None:
            raise LLMError("ollama unreachable or too slow (TimeoutError)")

    rec = Rec()
    n = asyncio.run(run_briefings(_S([_brief(min_items=1)]), st, {"d1": rec}, llm=FailLLM()))
    assert n == 0
    assert st.recent_briefings() == []
    assert rec.sent == []
