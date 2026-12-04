"""Tests for the rbw Home Assistant integration."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any


def fake_hass(runtime: Any, *, entry_id: str = "entry", options: dict | None = None, **extra: Any):
    """A hass whose one rbw config entry carries ``runtime`` as its runtime data."""
    entry = SimpleNamespace(entry_id=entry_id, options=options or {}, runtime_data=runtime)
    config_entries = SimpleNamespace(
        async_get_entry=lambda eid: entry if eid == entry_id else None,
        async_entries=lambda *args: [],
    )
    return SimpleNamespace(config_entries=config_entries, **extra)
