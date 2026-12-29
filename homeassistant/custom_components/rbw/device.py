"""The device that all entities of one rbw API server share."""

from __future__ import annotations

from typing import Any

from homeassistant.helpers.device_registry import DeviceInfo

from .const import DOMAIN
from .coordinator import RbwStatusCoordinator


def rbw_device_info(
    coordinator: RbwStatusCoordinator, entry_id: str, configuration_url: str | None
) -> DeviceInfo:
    """Describe the server, with the agent version once a status poll reported it."""
    values: dict[str, Any] = {
        "identifiers": {(DOMAIN, entry_id)},
        "name": "rbw",
        "manufacturer": "rbw",
        "model": "Policy API",
    }
    if configuration_url is not None:
        values["configuration_url"] = configuration_url
    data = coordinator.data
    if data is not None and data.status is not None:
        values["sw_version"] = data.status.agent_version
        values["model_id"] = f"API v{data.status.api_version}"
    return DeviceInfo(**values)
