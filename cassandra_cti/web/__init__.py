# CassandraCTI - Modular Cyber Threat Intelligence Aggregator
# Copyright (C) 2025 Franck Ferman
# web/__init__.py
"""Self-contained aiohttp web dashboard. Exposes the server, the app factory,
and the pub/sub hub that streams live events to connected browsers."""
from __future__ import annotations
from .app import DashboardHub, WebDashboardServer, create_app, get_server

__all__ = ["DashboardHub", "WebDashboardServer", "create_app", "get_server"]
