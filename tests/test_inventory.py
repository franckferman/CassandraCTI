# CassandraCTI - Modular Cyber Threat Intelligence Aggregator
# Copyright (C) 2025 Franck Ferman
# tests/test_inventory.py
#
# The shared inventory model (cassandra_cti.inventory) and the `inventory-*` CLI
# verbs. Both the dashboard and the CLI go through this core, so backward
# compatibility with the historical flat `terms: [str]` shape, the per-item
# enable/alias semantics, and the comment-preserving save are pinned here.
import pytest
import yaml
from typer.testing import CliRunner

from cassandra_cti import inventory as inv
from cassandra_cti.cli import app
from pathlib import Path

runner = CliRunner()


# --------------------------------------------------------------------------- #
# core: normalize / match_terms
# --------------------------------------------------------------------------- #
def test_normalize_accepts_legacy_string_terms() -> None:
    out = inv.normalize({"terms": ["Fortinet", "Cisco"]})
    assert [it["name"] for it in out["items"]] == ["Fortinet", "Cisco"]
    assert all(it["enabled"] and it["aliases"] == [] for it in out["items"])


def test_normalize_accepts_structured_terms_and_defaults() -> None:
    out = inv.normalize({"enabled": True, "match_mode": "filter", "editable": True,
                         "terms": [{"name": "VMware", "aliases": ["ESXi"]},
                                   {"name": "Citrix", "enabled": False}]})
    assert out["enabled"] is True and out["match_mode"] == "filter" and out["editable"] is True
    assert out["items"][0] == {"name": "VMware", "enabled": True, "aliases": ["ESXi"]}
    assert out["items"][1]["enabled"] is False


def test_normalize_dedups_by_name_case_insensitive_and_drops_empty() -> None:
    out = inv.normalize({"terms": ["Cisco", "cisco", "   ", {"name": ""}, {"aliases": ["x"]}]})
    assert [it["name"] for it in out["items"]] == ["Cisco"]


def test_normalize_bad_mode_falls_back_to_highlight() -> None:
    assert inv.normalize({"match_mode": "nonsense"})["match_mode"] == "highlight"


def test_is_editable_defaults_on_and_respects_explicit_false() -> None:
    # Editing is on unless the operator explicitly locks it with editable: false.
    assert inv.is_editable(None) is True
    assert inv.is_editable({}) is True
    assert inv.is_editable({"terms": ["X"]}) is True
    assert inv.is_editable({"editable": False}) is False
    assert inv.is_editable({"editable": True}) is True
    # normalize carries the same default.
    assert inv.normalize({"terms": ["X"]})["editable"] is True
    assert inv.normalize({"editable": False})["editable"] is False


def test_match_terms_flattens_active_names_and_aliases() -> None:
    terms = [{"name": "VMware", "aliases": ["ESXi", "vCenter"]},
             {"name": "Citrix", "enabled": False, "aliases": ["NetScaler"]},
             "Fortinet"]
    assert inv.match_terms({"terms": terms}) == ["VMware", "ESXi", "vCenter", "Fortinet"]


def test_match_terms_dedups_name_alias_overlap_case_insensitive() -> None:
    terms = [{"name": "Cisco", "aliases": ["cisco", "IOS"]}, {"name": "ios"}]
    assert inv.match_terms({"terms": terms}) == ["Cisco", "IOS"]


# --------------------------------------------------------------------------- #
# core: validation
# --------------------------------------------------------------------------- #
def test_validate_items_rejects_non_list() -> None:
    with pytest.raises(inv.InventoryError):
        inv.validate_items({"name": "x"})


def test_validate_items_rejects_empty_name() -> None:
    with pytest.raises(inv.InventoryError):
        inv.validate_items([{"name": "   "}])


def test_validate_items_rejects_duplicates() -> None:
    with pytest.raises(inv.InventoryError):
        inv.validate_items([{"name": "A"}, {"name": "a"}])


def test_validate_items_enforces_caps() -> None:
    with pytest.raises(inv.InventoryError):
        inv.validate_items([{"name": "A"}] * (inv.MAX_ITEMS + 1))
    with pytest.raises(inv.InventoryError):
        inv.validate_items([{"name": "x" * (inv.MAX_NAME + 1)}])


def test_validate_items_normalizes_strings_and_aliases() -> None:
    out = inv.validate_items(["Fortinet", {"name": " VMware ", "aliases": [" ESXi ", ""]}])
    assert out[0] == {"name": "Fortinet", "enabled": True, "aliases": []}
    assert out[1] == {"name": "VMware", "enabled": True, "aliases": ["ESXi"]}


# --------------------------------------------------------------------------- #
# core: serialization / block mutation
# --------------------------------------------------------------------------- #
def test_term_to_yaml_uses_minimal_form() -> None:
    assert inv.term_to_yaml({"name": "Cisco", "enabled": True, "aliases": []}) == "Cisco"
    assert inv.term_to_yaml({"name": "VMware", "enabled": True, "aliases": ["ESXi"]}) == \
        {"name": "VMware", "aliases": ["ESXi"]}
    assert inv.term_to_yaml({"name": "Citrix", "enabled": False, "aliases": []}) == \
        {"name": "Citrix", "enabled": False}


def test_apply_to_block_leaves_editable_untouched() -> None:
    block = {"editable": True, "enabled": False, "terms": ["old"]}
    inv.apply_to_block(block, items=[{"name": "New", "enabled": True, "aliases": []}],
                       enabled=True, match_mode="filter")
    assert block["editable"] is True  # operator control preserved
    assert block["enabled"] is True and block["match_mode"] == "filter"
    assert block["terms"] == ["New"]


def test_apply_to_block_rejects_bad_mode() -> None:
    with pytest.raises(inv.InventoryError):
        inv.apply_to_block({}, items=[], match_mode="bogus")


def test_save_inventory_round_trip_preserves_comments(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        "# top comment\n"
        "schema_version: 1\n"
        "inventory:\n"
        "  enabled: false\n"
        "  editable: true  # keep me\n"
        "  terms:\n"
        "    - \"Fortinet\"\n",
        encoding="utf-8")
    inv.save_inventory(cfg, items=[{"name": "Cisco", "enabled": True, "aliases": ["IOS"]},
                                   {"name": "Ivanti", "enabled": False, "aliases": []}],
                       enabled=True, match_mode="filter")
    text = cfg.read_text(encoding="utf-8")
    assert "# top comment" in text and "# keep me" in text  # comments survive
    data = yaml.safe_load(text)
    assert data["inventory"]["enabled"] is True
    assert data["inventory"]["match_mode"] == "filter"
    assert data["inventory"]["editable"] is True
    # Minimal representation: aliased/disabled become mappings, plain stays a string.
    assert data["inventory"]["terms"][0] == {"name": "Cisco", "aliases": ["IOS"]}
    assert data["inventory"]["terms"][1] == {"name": "Ivanti", "enabled": False}


def test_save_inventory_bad_mode_does_not_write(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text("inventory:\n  terms: [\"Fortinet\"]\n", encoding="utf-8")
    before = cfg.read_text(encoding="utf-8")
    with pytest.raises(inv.InventoryError):
        inv.save_inventory(cfg, items=[{"name": "X", "enabled": True, "aliases": []}],
                           match_mode="bogus")
    assert cfg.read_text(encoding="utf-8") == before  # untouched on validation failure


# --------------------------------------------------------------------------- #
# CLI verbs
# --------------------------------------------------------------------------- #
def _inv(cfg_path: Path) -> dict:
    with open(cfg_path, "r", encoding="utf-8") as f:
        return (yaml.safe_load(f) or {}).get("inventory", {})


def test_cli_inventory_add_creates_block_and_lists(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    r = runner.invoke(app, ["inventory-add", "Fortinet", "--config", str(cfg)])
    assert r.exit_code == 0, r.output
    assert "Added: Fortinet" in r.output
    assert _inv(cfg)["terms"] == ["Fortinet"]

    r2 = runner.invoke(app, ["inventory-list", "--config", str(cfg)])
    assert r2.exit_code == 0
    assert "Fortinet" in r2.output


def test_cli_inventory_add_with_aliases_and_disabled(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    r = runner.invoke(app, ["inventory-add", "VMware", "--aliases", "ESXi, vCenter",
                            "--disabled", "--config", str(cfg)])
    assert r.exit_code == 0, r.output
    item = _inv(cfg)["terms"][0]
    assert item == {"name": "VMware", "enabled": False, "aliases": ["ESXi", "vCenter"]}


def test_cli_inventory_add_merges_into_existing(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    runner.invoke(app, ["inventory-add", "Cisco", "--aliases", "IOS", "--config", str(cfg)])
    runner.invoke(app, ["inventory-add", "cisco", "--aliases", "NX-OS", "--config", str(cfg)])
    terms = _inv(cfg)["terms"]
    assert len(terms) == 1
    assert terms[0] == {"name": "Cisco", "aliases": ["IOS", "NX-OS"]}


def test_cli_inventory_enable_disable_remove(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    runner.invoke(app, ["inventory-add", "Ivanti", "--config", str(cfg)])
    r = runner.invoke(app, ["inventory-disable", "ivanti", "--config", str(cfg)])
    assert "disabled" in r.output
    assert _inv(cfg)["terms"][0] == {"name": "Ivanti", "enabled": False}

    runner.invoke(app, ["inventory-enable", "Ivanti", "--config", str(cfg)])
    assert _inv(cfg)["terms"][0] == "Ivanti"  # back to minimal form

    r2 = runner.invoke(app, ["inventory-remove", "Ivanti", "--config", str(cfg)])
    assert "Removed: Ivanti" in r2.output
    assert _inv(cfg)["terms"] == []


def test_cli_inventory_remove_missing_is_graceful(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    runner.invoke(app, ["inventory-add", "Fortinet", "--config", str(cfg)])
    r = runner.invoke(app, ["inventory-remove", "Nope", "--config", str(cfg)])
    assert r.exit_code == 0
    assert "No matching item found" in r.output


def test_cli_inventory_preserves_other_sources(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text("sources:\n  rss:\n    enabled: true\n    feeds: []\n", encoding="utf-8")
    runner.invoke(app, ["inventory-add", "Fortinet", "--config", str(cfg)])
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert data["sources"]["rss"]["enabled"] is True  # untouched
    assert data["inventory"]["terms"] == ["Fortinet"]
