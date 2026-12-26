"""Tests of the problem binary sensor."""

from collections.abc import Callable

import pytest
from homeassistant.const import STATE_OFF, STATE_ON
from homeassistant.core import HomeAssistant
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant.common import MockConfigEntry

from .conftest import PUBLIC_IPV4
from .dns_server import FakeDnsServer


@pytest.fixture
async def entity_id(
    hass: HomeAssistant,
    entity_registry: er.EntityRegistry,
    dns_server: FakeDnsServer,
    config_entry: MockConfigEntry,
    mock_public_ips: Callable[[str | None, str | None], None],
) -> str:
    """Set up the entry and return the entity ID of its sensor."""
    assert await hass.config_entries.async_setup(config_entry.entry_id)
    entity_id = entity_registry.async_get_entity_id(
        "binary_sensor", "pdns", config_entry.entry_id
    )
    assert entity_id is not None
    return entity_id


async def test_no_problem_after_an_update(hass: HomeAssistant, entity_id: str) -> None:
    """The sensor is off and shows the public address."""
    state = hass.states.get(entity_id)

    assert state.state == STATE_OFF
    assert state.attributes["device_class"] == "problem"
    assert state.attributes["public_ip"] == PUBLIC_IPV4


@pytest.mark.xfail(
    strict=True,
    reason="Known bug: the sensor becomes unavailable instead of on",
)
async def test_problem_after_a_failed_update(
    hass: HomeAssistant,
    entity_id: str,
    config_entry: MockConfigEntry,
    mock_public_ips: Callable[[str | None, str | None], None],
) -> None:
    """The sensor turns on when the last update failed, as the README says."""
    mock_public_ips(None, None)
    await config_entry.runtime_data.async_refresh()
    await hass.async_block_till_done()

    assert hass.states.get(entity_id).state == STATE_ON
