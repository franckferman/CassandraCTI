# CassandraCTI - Modular Cyber Threat Intelligence Aggregator
# Copyright (C) 2025 Franck Ferman
# transports/__init__.py
"""Transport registry. Maps a transport type name to its class and builds an
instance from the connector params."""
from __future__ import annotations
from typing import Any
from .teams import TeamsTransport
from .discord import DiscordTransport
from .telegram import TelegramTransport
from .smtp import SMTPTransport
from .web import WebTransport
from .signal import SignalTransport

REGISTRY = {
    "teams": TeamsTransport,
    "discord": DiscordTransport,
    "telegram": TelegramTransport,
    "smtp": SMTPTransport,
    "web": WebTransport,
    "signal": SignalTransport,
}


def build_transport(ttype: str, params: dict) -> Any:
    """Instantiate the transport registered under `ttype` with `params`."""
    cls = REGISTRY.get(ttype)
    if not cls:
        raise ValueError(f"Unknown transport type: {ttype}")
    return cls(**params)
