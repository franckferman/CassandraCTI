# CassandraCTI - Modular Cyber Threat Intelligence Aggregator
# Copyright (C) 2025 Franck Ferman
# inventory.py
#
# The shared inventory model. The inventory is the list of names the dashboard
# watches (vendors, products, OS, or company/entity names). It lives under the
# `inventory` config block. Historically a flat list of strings
# (`terms: [str]`); it now also accepts per-item objects
# (`{name, enabled, aliases}`) so items can be toggled and given aliases.
#
# This module is the one place that understands both shapes, so the CLI
# (`inventory-*` verbs), the web dashboard (GET/PUT /api/inventory) and the
# matcher all agree on what a term is. No Qt, no aiohttp here.
from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

# Defensive caps: a dashboard write must not be able to bloat the config file.
MAX_ITEMS = 1000
MAX_NAME = 200
MAX_ALIASES = 50
VALID_MODES = ("highlight", "filter")


class InventoryError(ValueError):
    """Raised when an inventory payload is malformed (the web layer maps this
    to HTTP 400; the CLI lets it surface as a BadParameter)."""


def _coerce_item(raw: Any) -> Optional[Dict[str, Any]]:
    """Normalize one raw term (a bare string or a mapping) to
    {name, enabled, aliases}, or None when it carries no usable name."""
    if isinstance(raw, str):
        name = raw.strip()
        return {"name": name, "enabled": True, "aliases": []} if name else None
    if isinstance(raw, dict):
        name = str(raw.get("name", "")).strip()
        if not name:
            return None
        aliases: List[str] = []
        for a in (raw.get("aliases") or []):
            a = str(a).strip()
            if a:
                aliases.append(a)
        return {"name": name, "enabled": bool(raw.get("enabled", True)), "aliases": aliases}
    return None


def is_editable(inv: Optional[Dict[str, Any]]) -> bool:
    """Whether the dashboard is allowed to edit this inventory. Editing is on by
    default so a casual user can curate the list from the browser without first
    touching a config file; an operator who wants a locked, read-only dashboard
    (a wall display, a shared view) sets `editable: false`. This is only about
    whether writes are permitted at all; authentication (a token) is a separate,
    also-optional control handled by the web layer."""
    return bool((inv or {}).get("editable", True))


def normalize(inv: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Structured view of an inventory block, de-duplicated by name
    (case-insensitive, first wins). Drives the management UI and `inventory-list`."""
    inv = inv or {}
    items: List[Dict[str, Any]] = []
    seen = set()
    for raw in (inv.get("terms") or []):
        it = _coerce_item(raw)
        if not it:
            continue
        key = it["name"].lower()
        if key in seen:
            continue
        seen.add(key)
        items.append(it)
    mode = inv.get("match_mode", "highlight")
    if mode not in VALID_MODES:
        mode = "highlight"
    return {
        "enabled": bool(inv.get("enabled")),
        "match_mode": mode,
        "editable": is_editable(inv),
        "items": items,
    }


def match_terms(inv: Optional[Dict[str, Any]]) -> List[str]:
    """Flat terms the dashboard matches on: each active item's name and its
    aliases, de-duplicated case-insensitively, order preserved. A disabled item
    contributes nothing."""
    out: List[str] = []
    seen = set()
    for it in normalize(inv)["items"]:
        if not it["enabled"]:
            continue
        for term in [it["name"], *it["aliases"]]:
            key = term.lower()
            if key not in seen:
                seen.add(key)
                out.append(term)
    return out


def validate_items(payload: Any) -> List[Dict[str, Any]]:
    """Validate a client-supplied items list and return it normalized. Raises
    InventoryError on any problem; names must be unique (case-insensitive)."""
    if not isinstance(payload, list):
        raise InventoryError("items must be a list")
    if len(payload) > MAX_ITEMS:
        raise InventoryError(f"too many items (max {MAX_ITEMS})")
    out: List[Dict[str, Any]] = []
    seen = set()
    for raw in payload:
        it = _coerce_item(raw)
        if it is None:
            raise InventoryError("each item needs a non-empty name")
        if len(it["name"]) > MAX_NAME:
            raise InventoryError(f"name too long (max {MAX_NAME})")
        if len(it["aliases"]) > MAX_ALIASES:
            raise InventoryError(f"too many aliases for '{it['name']}' (max {MAX_ALIASES})")
        for a in it["aliases"]:
            if len(a) > MAX_NAME:
                raise InventoryError(f"alias too long (max {MAX_NAME})")
        key = it["name"].lower()
        if key in seen:
            raise InventoryError(f"duplicate name: {it['name']}")
        seen.add(key)
        out.append(it)
    return out


def term_to_yaml(it: Dict[str, Any]) -> Any:
    """Minimal on-disk form: a bare string when the item is active and has no
    aliases, else a mapping. Keeps hand-written inventories simple and diffs small."""
    if it["enabled"] and not it["aliases"]:
        return it["name"]
    m: Dict[str, Any] = {"name": it["name"]}
    if not it["enabled"]:
        m["enabled"] = False
    if it["aliases"]:
        m["aliases"] = list(it["aliases"])
    return m


def apply_to_block(block: Dict[str, Any], *, items: List[Dict[str, Any]],
                   enabled: Optional[bool] = None,
                   match_mode: Optional[str] = None) -> None:
    """Write items/enabled/match_mode into an existing inventory block in place,
    leaving `editable` and any other keys untouched. Works on a plain dict or a
    ruamel CommentedMap, so both the CLI and the web layer reuse it. `editable`
    is deliberately never set here: it is an operator-only control."""
    if match_mode is not None and match_mode not in VALID_MODES:
        raise InventoryError(f"match_mode must be one of {VALID_MODES}")
    block["terms"] = [term_to_yaml(it) for it in items]
    if enabled is not None:
        block["enabled"] = bool(enabled)
    if match_mode is not None:
        block["match_mode"] = match_mode


def save_inventory(config_path, *, items: List[Dict[str, Any]],
                   enabled: Optional[bool] = None,
                   match_mode: Optional[str] = None) -> None:
    """Persist the inventory into config.yaml with a comment-preserving round
    trip (ruamel, as gui/confio.py does for the LLM block), via an atomic
    temp-file replace so a failed write never leaves a half-truncated config.
    `editable` in the file is never changed here."""
    from ruamel.yaml import YAML

    path = Path(config_path)
    yaml = YAML()
    yaml.preserve_quotes = True
    yaml.indent(mapping=2, sequence=4, offset=2)

    data: Dict[str, Any] = {}
    if path.exists():
        with path.open("r", encoding="utf-8") as fh:
            data = yaml.load(fh) or {}

    block = data.get("inventory")
    if block is None:
        block = {}
        data["inventory"] = block
    # Validate/serialize before touching disk.
    apply_to_block(block, items=items, enabled=enabled, match_mode=match_mode)

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".cassandra-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            yaml.dump(data, fh)
        os.replace(tmp, str(path))
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
