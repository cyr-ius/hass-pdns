"""Tests of the coordinator."""

from typing import Any

import pytest
from homeassistant.core import HomeAssistant
from pytest_homeassistant.common import MockConfigEntry

from custom_components.pdns.const import (
    CONF_IP_VERSION,
    CONF_TSIG_ALGORITHM,
    CONF_TTL,
    DOMAIN,
)

from .conftest import PUBLIC_IPV4
from .dns_server import FakeDnsServer


@pytest.mark.usefixtures("mock_public_ips")
async def test_entry_created_by_an_old_version(
    hass: HomeAssistant, dns_server: FakeDnsServer, entry_data: dict[str, Any]
) -> None:
    """An entry without the recent settings still updates the A record only."""
    for key in (CONF_IP_VERSION, CONF_TSIG_ALGORITHM, CONF_TTL):
        del entry_data[key]
    entry = MockConfigEntry(domain=DOMAIN, data=entry_data)
    entry.add_to_hass(hass)

    assert await hass.config_entries.async_setup(entry.entry_id)

    assert dns_server.records == {"A": (300, PUBLIC_IPV4)}
