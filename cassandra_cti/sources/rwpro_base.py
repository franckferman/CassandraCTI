# sources/rwpro_base.py
"""Shared base for ransomware.live PRO-only feeds, authenticated with an
X-API-KEY header.

These endpoints have no free/v2/posts.json fallback, so without a valid api_key
the source degrades gracefully, logging a warning and yielding nothing instead of
failing the run (the pipeline isolates each source, so others are unaffected).
"""
from __future__ import annotations
import json
import logging
import socket
from typing import Any, List

import aiohttp

from ..models import Event
from ..net import ssl_ctx, read_capped

PRO_BASE = "https://api-pro.ransomware.live"
_UA = "cassandra-cti/2.0"


def clean_key(k: str | None) -> str:
    """Normalize an API key, treating an unexpanded ${VAR} placeholder as empty."""
    k = (k or "").strip()
    # An unexpanded ${VAR} placeholder (missing env var) counts as no key.
    if not k or (k.startswith("${") and k.endswith("}")):
        return ""
    return k


class RwProSource:
    """Base PRO-only source. Subclasses set `source` and implement `_path()` +
    `_normalize(data)`."""
    source = "ransomware.pro"

    def __init__(self, api_key: str | None = None, pro_base: str = PRO_BASE) -> None:
        self.api_key = clean_key(api_key)
        self.pro_base = pro_base.rstrip("/")

    def _path(self) -> str:
        raise NotImplementedError

    def _normalize(self, data: Any) -> List[Event]:
        raise NotImplementedError

    async def _get_json(self, path: str) -> Any:
        conn = aiohttp.TCPConnector(family=socket.AF_INET, ssl=ssl_ctx())
        headers = {"User-Agent": _UA, "Accept": "application/json",
                   "X-API-KEY": self.api_key}
        async with aiohttp.ClientSession(
            connector=conn, timeout=aiohttp.ClientTimeout(total=30)
        ) as s:
            async with s.get(self.pro_base + path, headers=headers) as r:
                r.raise_for_status()
                return json.loads(await read_capped(r))

    async def fetch(self) -> List[Event]:
        """Fetch and normalize the PRO feed, or skip when no api_key is set."""
        log = logging.getLogger("cassandra-cti." + self.source)
        if not self.api_key:
            log.warning("source '%s' requires a PRO api_key -- skipping (no fallback)",
                        self.source)
            return []
        try:
            data = await self._get_json(self._path())
        except Exception as e:
            log.warning("%s feed failed: %r", self.source, e)
            return []
        return self._normalize(data)
