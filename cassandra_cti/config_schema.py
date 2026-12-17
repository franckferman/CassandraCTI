# CassandraCTI - Modular Cyber Threat Intelligence Aggregator
# Copyright (C) 2025 Franck Ferman
# config_schema.py
"""Pydantic models that validate config.yaml before it is parsed into the
dataclasses in config.py. Validation runs first so a malformed file fails with
a clear error rather than a later attribute error."""
from __future__ import annotations
from pydantic import BaseModel, Field
from typing import List, Dict, Any, Optional


class Feed(BaseModel):
    """One RSS feed entry, its display name, URL and optional tags."""

    name: str
    url: str
    tags: List[str] = Field(default_factory=list)


class RSSCfg(BaseModel):
    """The ``rss`` source block, a toggle plus its list of feeds."""

    enabled: bool = True
    feeds: List[Feed] = Field(default_factory=list)


class Route(BaseModel):
    """A delivery route, the selector that picks events plus its transports."""

    name: str
    include_sources: Optional[List[str]] = None
    include_tags: Optional[List[str]] = None
    include_regex: Optional[str] = None
    include_terms: Optional[List[str]] = None
    transports: List[str] = Field(default_factory=list)
    template: Optional[str] = None


class Briefing(BaseModel):
    """A scheduled recap, its cadence, selector, size bounds and framing."""

    name: str
    transports: List[str] = Field(default_factory=list)
    schedule: str = "24h"
    at: Optional[str] = None      # wall-clock time like "08:00", local zone
    include_sources: Optional[List[str]] = None
    include_tags: Optional[List[str]] = None
    include_regex: Optional[str] = None
    include_terms: Optional[List[str]] = None
    min_items: int = 1
    max_items: int = 40
    top_n: int = 0
    focus: Optional[str] = None   # what "important" means for THIS channel
    title: Optional[str] = None
    template: Optional[str] = None


class SettingsModel(BaseModel):
    """Top-level config schema, every recognized top-level block."""

    schema_version: int = 1
    scheduler: Dict[str, Any] = Field(default_factory=dict)
    sources: Dict[str, Any] = Field(default_factory=dict)
    filters: Dict[str, Any] = Field(default_factory=dict)
    transports: Dict[str, Any] = Field(default_factory=dict)
    routes: List[Route] = Field(default_factory=list)
    briefings: List[Briefing] = Field(default_factory=list)
    store: Dict[str, Any] = Field(default_factory=dict)
    logging: Dict[str, Any] = Field(default_factory=dict)
    metrics: Dict[str, Any] = Field(default_factory=dict)
    inventory: Dict[str, Any] = Field(default_factory=dict)
    llm: Dict[str, Any] = Field(default_factory=dict)
