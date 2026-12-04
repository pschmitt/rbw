"""Polling and safe status tracking for the rbw API device."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import timedelta

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import RbwApiClient, RbwApiError, RbwApiStatus
from .const import (
    DEFAULT_ACCOUNT,
    DOMAIN,
    ISSUE_CLIENT_CERT,
    ISSUE_DEFAULT_ACCOUNT_LOCKED,
    ISSUE_STATUS_PERMISSION,
    ISSUE_STATUS_UNAVAILABLE,
)

_LOGGER = logging.getLogger(__name__)
STATUS_UPDATE_INTERVAL = timedelta(seconds=60)


@dataclass(frozen=True, slots=True)
class RbwStatusData:
    """A poll result with only explicitly granted account lock states."""

    connected: bool
    status: RbwApiStatus | None = None
    error_code: str | None = None

    def account_status(self, account: str) -> str:
        """Return an account state or a safe reason it is unknown."""
        if self.status is not None:
            for account_status in self.status.accounts:
                if account_status.account == account:
                    return account_status.state
            return "unavailable"
        if self.error_code == ISSUE_STATUS_PERMISSION:
            return "status_permission_required"
        if self.error_code == ISSUE_CLIENT_CERT:
            return "authentication_failed"
        return "unavailable"

    def account_locked(self, account: str) -> bool | None:
        """Return lock state only when the server could confirm it."""
        state = self.account_status(account)
        if state not in ("locked", "unlocked"):
            return None
        return state == "locked"


class RbwStatusCoordinator(DataUpdateCoordinator[RbwStatusData]):
    """Poll the non-secret API status endpoint at a bounded interval."""

    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        client: RbwApiClient,
    ) -> None:
        super().__init__(
            hass,
            _LOGGER,
            config_entry=entry,
            name=f"{DOMAIN} status {entry.entry_id}",
            update_interval=STATUS_UPDATE_INTERVAL,
            always_update=False,
        )
        self.entry = entry
        self.client = client

    async def _async_update_data(self) -> RbwStatusData:
        """Fetch only API version, agent version, and granted lock states.

        A reply from the server, even a refusal, is data: the endpoint is
        reachable and the sensors say what is (not) known. Failing to reach
        it at all raises ``UpdateFailed``, so the coordinator reports the
        failed poll, backs off its logging and marks the entities unavailable.
        """
        entry_id = self.entry.entry_id
        try:
            status = await self.client.async_get_status()
        except RbwApiError as err:
            _LOGGER.debug(
                "rbw status check failed (code=%s, http_status=%s)",
                err.code,
                err.http_status,
            )
            _sync_status_issues(self.hass, entry_id, _failure_issue(err))
            if err.http_status is None:
                raise UpdateFailed(f"rbw API unreachable ({err.code})") from None
            return RbwStatusData(
                connected=True,
                error_code=(
                    ISSUE_STATUS_PERMISSION if err.http_status == 403 else err.code
                ),
            )

        _sync_status_issues(self.hass, entry_id, None)
        if any(
            account.account == DEFAULT_ACCOUNT and account.state == "locked"
            for account in status.accounts
        ):
            _create_status_issue(
                self.hass,
                entry_id,
                ISSUE_DEFAULT_ACCOUNT_LOCKED,
                is_fixable=True,
                data={"entry_id": entry_id, "account": DEFAULT_ACCOUNT},
            )
        else:
            ir.async_delete_issue(self.hass, DOMAIN, _issue_id(entry_id, ISSUE_DEFAULT_ACCOUNT_LOCKED))
        return RbwStatusData(connected=True, status=status)


# The issues that describe why a status poll failed: at most one is open.
STATUS_FAILURE_ISSUES = (ISSUE_CLIENT_CERT, ISSUE_STATUS_PERMISSION, ISSUE_STATUS_UNAVAILABLE)


def _failure_issue(err: RbwApiError) -> str | None:
    """The repair issue that matches a failed status poll, if any."""
    if err.authentication_error:
        return ISSUE_CLIENT_CERT
    if err.http_status == 403:
        return ISSUE_STATUS_PERMISSION
    if err.retryable or err.http_status is not None:
        return ISSUE_STATUS_UNAVAILABLE
    return None


def _sync_status_issues(hass: HomeAssistant, entry_id: str, active: str | None) -> None:
    """Open the issue for the current failure and close the others."""
    if active is not None:
        _create_status_issue(
            hass, entry_id, active, is_fixable=active == ISSUE_CLIENT_CERT
        )
    for issue in STATUS_FAILURE_ISSUES:
        if issue != active:
            ir.async_delete_issue(hass, DOMAIN, _issue_id(entry_id, issue))


def async_clear_status_issues(hass: HomeAssistant, entry_id: str) -> None:
    """Close every status issue of an entry that is unloading."""
    for issue in (*STATUS_FAILURE_ISSUES, ISSUE_DEFAULT_ACCOUNT_LOCKED):
        ir.async_delete_issue(hass, DOMAIN, _issue_id(entry_id, issue))


def _issue_id(entry_id: str, issue: str) -> str:
    return f"{issue}_{entry_id}"


def _create_status_issue(
    hass: HomeAssistant,
    entry_id: str,
    issue: str,
    *,
    is_fixable: bool = False,
    data: dict[str, str] | None = None,
) -> None:
    """Create a repair issue that contains no endpoint or credential values."""
    ir.async_create_issue(
        hass,
        DOMAIN,
        _issue_id(entry_id, issue),
        is_fixable=is_fixable,
        is_persistent=True,
        severity=ir.IssueSeverity.WARNING,
        translation_key=issue,
        data=data or {"entry_id": entry_id},
    )
