"""The integration against a real Home Assistant core.

The other tests fake Home Assistant, so platform code (entities, the config
entry lifecycle) is only exercised here. Skipped where
``pytest-homeassistant-custom-component`` is not installed; CI installs it.
"""

from __future__ import annotations

import importlib
import ssl
from unittest.mock import AsyncMock, patch

import pytest

pytest.importorskip("pytest_homeassistant_custom_component")

from homeassistant.config_entries import ConfigEntryState  # noqa: E402
from homeassistant.helpers import issue_registry as ir  # noqa: E402
from pytest_homeassistant_custom_component.common import MockConfigEntry  # noqa: E402

from custom_components.rbw import async_get_field, async_list_items  # noqa: E402
from custom_components.rbw.api import (  # noqa: E402
    RbwAccountStatus,
    RbwApiClient,
    RbwApiError,
    RbwApiStatus,
)
from custom_components.rbw.const import DOMAIN  # noqa: E402

DATA = {
    "base_url": "https://vault.example:24871",
    "ca_cert": "/config/rbw/ca.pem",
    "client_cert": "/config/rbw/client.pem",
    "client_key": "/config/rbw/client-key.pem",
}


@pytest.fixture(autouse=True)
def _enable_custom_integrations(enable_custom_integrations):
    return enable_custom_integrations


@pytest.mark.parametrize("platform", ["binary_sensor", "event", "sensor", "config_flow", "repairs"])
def test_every_platform_module_imports(platform: str) -> None:
    importlib.import_module(f"custom_components.rbw.{platform}")


async def _setup(hass, *, status=None, error=None):
    entry = MockConfigEntry(domain=DOMAIN, data=DATA, version=1, minor_version=2)
    entry.add_to_hass(hass)
    get_status = AsyncMock(return_value=status, side_effect=error)
    loop_threads: list[bool] = []

    def create_ssl_context(*args):
        # Must run in the executor, never in the event loop.
        import asyncio

        try:
            asyncio.get_running_loop()
            loop_threads.append(True)
        except RuntimeError:
            loop_threads.append(False)
        return ssl.create_default_context()

    with (
        # A plain function: the test harness runs mocks inline, not in the executor.
        patch.object(RbwApiClient, "create_ssl_context", staticmethod(create_ssl_context)),
        patch.object(RbwApiClient, "async_get_status", get_status),
    ):
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
    assert loop_threads == [False]
    return entry


async def test_setup_stores_runtime_data_and_unload_clears_it(hass) -> None:
    status = RbwApiStatus(1, "2.49.3", (RbwAccountStatus("default", "unlocked"),))
    entry = await _setup(hass, status=status)

    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.client is not None
    assert DOMAIN not in hass.data
    assert hass.states.get("binary_sensor.rbw_api_connected").state == "on"

    assert await hass.config_entries.async_unload(entry.entry_id)
    with pytest.raises(Exception, match="not loaded"):
        await async_list_items(hass, entry.entry_id)
    with pytest.raises(Exception, match="not loaded"):
        await async_get_field(hass, entry.entry_id, "item", "password")


async def test_unreachable_api_marks_the_connection_off_and_opens_an_issue(hass) -> None:
    error = RbwApiError("connection_error", "safe", retryable=True)
    entry = await _setup(hass, error=error)

    assert hass.states.get("binary_sensor.rbw_api_connected").state == "off"
    registry = ir.async_get(hass)
    assert registry.async_get_issue(DOMAIN, f"status_unavailable_{entry.entry_id}")

    assert await hass.config_entries.async_unload(entry.entry_id)
    assert registry.async_get_issue(DOMAIN, f"status_unavailable_{entry.entry_id}") is None
