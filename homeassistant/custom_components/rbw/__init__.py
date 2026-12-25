"""Home Assistant integration for explicit rbw field reads."""

from __future__ import annotations

import hashlib
import inspect
import logging
import ssl
from dataclasses import dataclass
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import Platform
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .access import (
    configured_items,
    consumer_domain,
    get_runtime,
    is_allowed,
    request_issue_id,
    with_items,
)
from .api import RbwApiClient, RbwApiError
from .const import (
    CONF_BASE_URL,
    CONF_CA_CERT,
    CONF_CLIENT_CERT,
    CONF_CLIENT_KEY,
    DOMAIN,
    ISSUE_ACCESS_REQUEST,
    ISSUE_API_UNAVAILABLE,
    ISSUE_CLIENT_CERT,
    ISSUE_REAUTHENTICATION_REQUIRED,
)
from .coordinator import RbwStatusCoordinator, async_clear_status_issues

_LOGGER = logging.getLogger(__name__)
PLATFORMS = (
    Platform.BINARY_SENSOR,
    getattr(Platform, "EVENT", "event"),
    Platform.SENSOR,
)
__all__ = ["async_get_field", "async_list_items"]


@dataclass(slots=True)
class RbwRuntimeData:
    """Runtime client and diagnostic status coordinator for one config entry."""

    client: RbwApiClient
    coordinator: RbwStatusCoordinator
    configuration_url: str | None


type RbwConfigEntry = ConfigEntry[RbwRuntimeData]


async def async_migrate_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Access became deny by default: keep what integrations were explicitly set up to read."""
    if entry.version > 1:
        return False
    if entry.minor_version < 2:
        options = dict(entry.options)
        for domain, items in configured_items(
            hass.config_entries.async_entries(), entry.entry_id
        ).items():
            options = with_items(options, domain, items)
        hass.config_entries.async_update_entry(entry, options=options, minor_version=2)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: RbwConfigEntry) -> bool:
    """Create an API client without making network calls during startup."""
    try:
        base_url = RbwApiClient.validate_base_url(entry.data[CONF_BASE_URL])
        configuration_url = base_url
        # Reads the certificate files (stat, load): never in the event loop.
        context = await hass.async_add_executor_job(
            RbwApiClient.create_ssl_context,
            entry.data[CONF_CA_CERT],
            entry.data[CONF_CLIENT_CERT],
            entry.data[CONF_CLIENT_KEY],
        )
    except (KeyError, ValueError, OSError, ssl.SSLError):
        base_url = "https://invalid.local"
        configuration_url = None
        context = None
        _create_issue(hass, entry.entry_id, ISSUE_CLIENT_CERT)
    client = RbwApiClient(
        async_get_clientsession(hass),
        base_url,
        context,
    )
    coordinator = RbwStatusCoordinator(hass, entry, client)
    entry.runtime_data = RbwRuntimeData(client, coordinator, configuration_url)
    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    # Do not hold HA startup open for a remote status request.
    entry.async_create_background_task(
        hass,
        coordinator.async_refresh(),
        f"rbw status refresh {entry.entry_id}",
    )
    return True


async def async_unload_entry(hass: HomeAssistant, entry: RbwConfigEntry) -> bool:
    """Drop the client when its config entry unloads."""
    if not await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        return False
    # The public API reports an unloaded entry as such.
    entry.runtime_data = None  # type: ignore[assignment]
    # The status issues describe the poll that no longer runs; the next
    # setup opens them again if they still apply.
    async_clear_status_issues(hass, entry.entry_id)
    return True


async def async_remove_entry(hass: HomeAssistant, entry: RbwConfigEntry) -> None:
    """Close every repair issue of a deleted entry, requests for access included."""
    registry = ir.async_get(hass)
    for domain, issue_id in list(registry.issues):
        issue = registry.issues[(domain, issue_id)]
        if domain == DOMAIN and (issue.data or {}).get("entry_id") == entry.entry_id:
            ir.async_delete_issue(hass, DOMAIN, issue_id)


async def async_get_field(
    hass: HomeAssistant,
    entry_id: str,
    item_id: str,
    field_id: str,
    *,
    consumer: str | None = None,
) -> dict[str, str | bool | None]:
    """Fetch one rbw field through a configured mTLS client.

    This is the integration API for other Home Assistant integrations. It
    performs a fresh request on every call, never caches the returned value,
    and raises ``HomeAssistantError`` on any denial or transport failure.
    The result includes the server's ``sensitive`` flag for caller handling.
    """
    client = _get_client(hass, entry_id)
    if client is None:
        raise HomeAssistantError("The selected rbw config entry is not loaded")

    detected_consumer = _detect_caller_consumer()
    _check_access(hass, entry_id, detected_consumer or consumer, item_id)
    # A caller may name itself more precisely, but not as another integration:
    # the name ends up in rbw's audit log.
    if detected_consumer and consumer_domain(consumer) != consumer_domain(detected_consumer):
        resolved_consumer = detected_consumer
    else:
        resolved_consumer = consumer or detected_consumer
    try:
        try:
            result = await client.async_get_field(
                item_id,
                field_id,
                consumer=resolved_consumer,
            )
        except TypeError:
            result = await client.async_get_field(item_id, field_id)
    except RbwApiError as err:
        _schedule_audit_refresh(hass, entry_id)
        _LOGGER.warning("rbw API request failed (code=%s, retryable=%s)", err.code, err.retryable)
        if err.authentication_error:
            outcome = "authentication"
        elif err.code == ISSUE_REAUTHENTICATION_REQUIRED:
            outcome = "reauthentication"
        elif err.retryable:
            outcome = "unavailable"
        else:
            # Denials and missing fields are request-specific. Surface them to
            # the caller; changing the integration connection cannot fix them.
            outcome = "denied"
        _sync_request_issues(hass, entry_id, item_id, field_id, outcome)
        raise HomeAssistantError(f"rbw request failed ({err.code})") from None

    _schedule_audit_refresh(hass, entry_id)
    _sync_request_issues(hass, entry_id, item_id, field_id, "success")
    return result


async def async_list_items(hass: HomeAssistant, entry_id: str) -> list[dict[str, Any]]:
    """The vault items the calling integration may read, for its forms: never field values.

    Each has ``id``, ``name`` (``None`` while the vault is locked) and the granted
    ``fields``. It is empty for an integration without access, which then uses
    ``async_get_field`` with an item ID to ask for it through a repair.
    """
    client = _get_client(hass, entry_id)
    if client is None:
        raise HomeAssistantError("The selected rbw config entry is not loaded")
    entry = hass.config_entries.async_get_entry(entry_id)
    consumer = _detect_caller_consumer()
    domain = consumer_domain(consumer)
    if entry is None or not domain:
        return []
    try:
        items = await client.async_list_items(consumer=consumer)
    except RbwApiError as err:
        raise HomeAssistantError(f"rbw request failed ({err.code})") from None
    return [item for item in items if is_allowed(entry.options, domain, item["id"])]


def _check_access(hass: HomeAssistant, entry_id: str, consumer: str | None, item_id: str) -> None:
    """Deny by default, and ask once: a repair lets the user allow this integration and item."""
    entry = hass.config_entries.async_get_entry(entry_id)
    if not isinstance(getattr(entry, "runtime_data", None), RbwRuntimeData):
        return
    domain = consumer_domain(consumer)
    if entry is not None and is_allowed(entry.options, domain, item_id):
        return
    _LOGGER.warning("rbw denied access for integration %s; see Repairs to allow it", domain)
    if domain:
        ir.async_create_issue(
            hass,
            DOMAIN,
            request_issue_id(entry_id, domain, item_id),
            is_fixable=True,
            is_persistent=True,
            severity=ir.IssueSeverity.WARNING,
            translation_key=ISSUE_ACCESS_REQUEST,
            translation_placeholders={"integration": domain, "item": item_id},
            data={"entry_id": entry_id, "domain": domain, "item_id": item_id},
        )
    raise HomeAssistantError(f"rbw access not allowed for integration {domain}")


def _detect_caller_consumer() -> str | None:
    """Identify the calling Home Assistant integration module for audit logging."""
    frame = inspect.currentframe()
    try:
        caller = frame.f_back if frame is not None else None
        while caller is not None:
            module_name = caller.f_globals.get("__name__", "")
            if isinstance(module_name, str) and module_name:
                if module_name.startswith("custom_components."):
                    parts = module_name.split(".")
                    if len(parts) >= 2 and parts[1] != DOMAIN:
                        return f"custom_components.{parts[1]}"
                elif module_name.startswith("homeassistant.components."):
                    parts = module_name.split(".")
                    if len(parts) >= 3 and parts[2] != DOMAIN:
                        return f"homeassistant.components.{parts[2]}"
            caller = caller.f_back
    finally:
        del frame
    return None


def _schedule_audit_refresh(hass: HomeAssistant, entry_id: str) -> None:
    """Refresh status in the background so event.rbw_audit reflects recent reads."""
    runtime = get_runtime(hass, entry_id)
    if not isinstance(runtime, RbwRuntimeData):
        return
    refresh = getattr(runtime.coordinator, "async_refresh", None)
    if not callable(refresh):
        return
    create_bg = getattr(hass, "async_create_background_task", None)
    if callable(create_bg):
        create_bg(refresh(), f"rbw audit refresh {entry_id}")


def _get_client(hass: HomeAssistant, entry_id: str) -> RbwApiClient | None:
    """Return the runtime client, accepting direct clients used by API consumers/tests."""
    runtime = get_runtime(hass, entry_id)
    return runtime.client if isinstance(runtime, RbwRuntimeData) else runtime


def _issue_id(entry_id: str, issue: str) -> str:
    return f"{issue}_{entry_id}"


def _request_issue_id(
    entry_id: str,
    item_id: str,
    field_id: str,
    issue: str = ISSUE_API_UNAVAILABLE,
) -> str:
    request_key = hashlib.sha256(f"{item_id}\0{field_id}".encode()).hexdigest()[:12]
    return f"{_issue_id(entry_id, issue)}_{request_key}"


# What a request's outcome does to the repair issues: the one it opens and the
# ones it closes. The request issues are per item and field, the client
# certificate issue is per entry.
_REQUEST_OUTCOMES: dict[str, tuple[str | None, tuple[str, ...]]] = {
    "success": (
        None,
        (ISSUE_API_UNAVAILABLE, ISSUE_REAUTHENTICATION_REQUIRED, ISSUE_CLIENT_CERT),
    ),
    "authentication": (ISSUE_CLIENT_CERT, (ISSUE_API_UNAVAILABLE,)),
    "reauthentication": (ISSUE_REAUTHENTICATION_REQUIRED, (ISSUE_API_UNAVAILABLE,)),
    "unavailable": (ISSUE_API_UNAVAILABLE, ()),
    "denied": (None, (ISSUE_API_UNAVAILABLE, ISSUE_REAUTHENTICATION_REQUIRED)),
}


def _sync_request_issues(
    hass: HomeAssistant, entry_id: str, item_id: str, field_id: str, outcome: str
) -> None:
    """Open and close the repair issues that a request's outcome calls for."""

    def issue_id(issue: str) -> str:
        if issue == ISSUE_CLIENT_CERT:
            return _issue_id(entry_id, issue)
        return _request_issue_id(entry_id, item_id, field_id, issue)

    create, delete = _REQUEST_OUTCOMES[outcome]
    for issue in delete:
        ir.async_delete_issue(hass, DOMAIN, issue_id(issue))
    if create is not None:
        _create_issue(
            hass,
            entry_id,
            create,
            issue_id=issue_id(create),
            request=None
            if create == ISSUE_CLIENT_CERT
            else {"item_id": item_id, "field_id": field_id},
        )


def _create_issue(
    hass: HomeAssistant,
    entry_id: str,
    issue: str,
    *,
    issue_id: str | None = None,
    request: dict[str, str] | None = None,
) -> None:
    """Create a persistent repair issue without including secret values."""
    ir.async_create_issue(
        hass,
        DOMAIN,
        issue_id or _issue_id(entry_id, issue),
        is_fixable=True,
        is_persistent=True,
        severity=ir.IssueSeverity.ERROR,
        translation_key=issue,
        data={"entry_id": entry_id, **(request or {})},
    )
