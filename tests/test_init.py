"""Tests of the config entry life cycle."""

from collections.abc import Callable

import pytest
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from pytest_homeassistant.common import MockConfigEntry

from .dns_server import FakeDnsServer


@pytest.mark.usefixtures("mock_public_ips")
async def test_setup_and_unload(
    hass: HomeAssistant, dns_server: FakeDnsServer, config_entry: MockConfigEntry
) -> None:
    """Setting up the entry updates the DNS, and the entry can be unloaded."""
    assert await hass.config_entries.async_setup(config_entry.entry_id)
    assert config_entry.state is ConfigEntryState.LOADED
    assert dns_server.updates == [{"A"}]

    assert await hass.config_entries.async_unload(config_entry.entry_id)
    assert config_entry.state is ConfigEntryState.NOT_LOADED


async def test_setup_is_retried_after_a_failure(
    hass: HomeAssistant,
    config_entry: MockConfigEntry,
    mock_public_ips: Callable[[str | None, str | None], None],
) -> None:
    """Home Assistant retries later when the first update fails."""
    mock_public_ips(None, None)

    assert not await hass.config_entries.async_setup(config_entry.entry_id)
    assert config_entry.state is ConfigEntryState.SETUP_RETRY
