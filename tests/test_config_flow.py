"""Tests of the config and options flows."""

from collections.abc import Callable
from typing import Any
from unittest.mock import patch

import pytest
from homeassistant.config_entries import SOURCE_USER, ConfigFlowResult
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant.common import MockConfigEntry

from custom_components.pdns import pdns
from custom_components.pdns.const import (
    CONF_IP_VERSION,
    DOMAIN,
    IP_VERSION_BOTH,
    IP_VERSION_V4,
    IP_VERSION_V6,
)

from .conftest import PUBLIC_IPV4, PUBLIC_IPV6
from .dns_server import ALIAS, FakeDnsServer

pytestmark = pytest.mark.usefixtures("mock_public_ips")

type SetPublicIps = Callable[[str | None, str | None], None]


async def _submit_user_form(
    hass: HomeAssistant, data: dict[str, Any]
) -> ConfigFlowResult:
    """Open the user form and submit it."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    return await hass.config_entries.flow.async_configure(result["flow_id"], data)


async def test_single_family(
    hass: HomeAssistant, dns_server: FakeDnsServer, entry_data: dict[str, Any]
) -> None:
    """The entry is created once a first update has succeeded."""
    result = await _submit_user_form(hass, entry_data)

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == f"PowerDNS ({ALIAS})"
    assert result["data"] == entry_data
    assert dns_server.updates == [{"A"}]


@pytest.mark.parametrize(
    ("error", "key"),
    [
        (pdns.InvalidConfig, "invalid_config"),
        (pdns.ServerNotFound, "server_not_found"),
        (pdns.ZoneNotFound, "zone_not_found"),
        (pdns.CannotConnect, "login_incorrect"),
        (pdns.TimeoutExpired, "timeout"),
        (pdns.DetectionFailed, "detect_failed"),
        (pdns.PDNSFailed, "update_failed"),
    ],
)
async def test_error_then_recovery(
    hass: HomeAssistant,
    dns_server: FakeDnsServer,
    entry_data: dict[str, Any],
    error: type[pdns.PDNSFailed],
    key: str,
) -> None:
    """Each failure has its own message and the form can be submitted again."""
    with patch.object(pdns.PDNS, "async_update", side_effect=error("failure")):
        result = await _submit_user_form(hass, entry_data)

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": key}

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], entry_data
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_alias_already_configured(
    hass: HomeAssistant, config_entry: MockConfigEntry, entry_data: dict[str, Any]
) -> None:
    """An alias is configured only once."""
    result = await _submit_user_form(hass, entry_data)

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


async def test_dual_stack_confirmed(
    hass: HomeAssistant, dns_server: FakeDnsServer, entry_data: dict[str, Any]
) -> None:
    """Both addresses are updated and shown before the entry is created."""
    data = entry_data | {CONF_IP_VERSION: IP_VERSION_BOTH}

    result = await _submit_user_form(hass, data)

    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "dual_success"
    assert PUBLIC_IPV4 in result["description_placeholders"]["ipv4_status"]
    assert PUBLIC_IPV6 in result["description_placeholders"]["ipv6_status"]
    assert dns_server.updates == [{"A", "AAAA"}]

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": "confirm_dual"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"] == data


@pytest.mark.parametrize(
    ("public_ips", "ip_version", "rdtype"),
    [
        ((PUBLIC_IPV4, None), IP_VERSION_V4, "A"),
        ((None, PUBLIC_IPV6), IP_VERSION_V6, "AAAA"),
    ],
)
async def test_dual_stack_fallback(
    hass: HomeAssistant,
    dns_server: FakeDnsServer,
    entry_data: dict[str, Any],
    mock_public_ips: SetPublicIps,
    public_ips: tuple[str | None, str | None],
    ip_version: str,
    rdtype: str,
) -> None:
    """With one address missing, nothing is updated until the user chooses."""
    mock_public_ips(*public_ips)

    result = await _submit_user_form(
        hass, entry_data | {CONF_IP_VERSION: IP_VERSION_BOTH}
    )

    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "dual_partial"
    assert result["menu_options"] == [f"use_{ip_version}", "back"]
    assert dns_server.updates == []

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": f"use_{ip_version}"}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"][CONF_IP_VERSION] == ip_version
    assert dns_server.updates[0] == {rdtype}


async def test_dual_stack_back(
    hass: HomeAssistant, entry_data: dict[str, Any], mock_public_ips: SetPublicIps
) -> None:
    """The user can return to the form instead of falling back."""
    mock_public_ips(PUBLIC_IPV4, None)
    result = await _submit_user_form(
        hass, entry_data | {CONF_IP_VERSION: IP_VERSION_BOTH}
    )

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": "back"}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "user"
    assert not result["errors"]


async def test_dual_stack_without_any_address(
    hass: HomeAssistant, entry_data: dict[str, Any], mock_public_ips: SetPublicIps
) -> None:
    """The form is shown again when no address is detected."""
    mock_public_ips(None, None)

    result = await _submit_user_form(
        hass, entry_data | {CONF_IP_VERSION: IP_VERSION_BOTH}
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "detect_failed"}


async def test_options_change_ip_version(
    hass: HomeAssistant, dns_server: FakeDnsServer, config_entry: MockConfigEntry
) -> None:
    """The new IP version is validated, saved, then used after the reload."""
    assert await hass.config_entries.async_setup(config_entry.entry_id)
    result = await hass.config_entries.options.async_init(config_entry.entry_id)
    assert result["type"] is FlowResultType.FORM
    assert result["data_schema"]({}) == {CONF_IP_VERSION: IP_VERSION_V4}

    with patch.object(
        pdns.PDNS, "async_update", side_effect=pdns.TimeoutExpired("failure")
    ):
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {CONF_IP_VERSION: IP_VERSION_V6}
        )
    assert result["errors"] == {"base": "timeout"}
    assert config_entry.options == {}

    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {CONF_IP_VERSION: IP_VERSION_V6}
    )
    await hass.async_block_till_done()

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert config_entry.options == {CONF_IP_VERSION: IP_VERSION_V6}
    assert config_entry.runtime_data.data["public_ip"] is None
    assert config_entry.runtime_data.data["public_ipv6"] == PUBLIC_IPV6
