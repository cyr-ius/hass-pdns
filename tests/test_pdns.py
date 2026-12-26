"""Tests of the DNS client, against a DNS server on the loopback."""

from collections.abc import Callable
from typing import Any

import pytest
from aiohttp import ClientError
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker

from custom_components.pdns import pdns
from custom_components.pdns.const import IP_VERSION_BOTH

from .conftest import PUBLIC_IPV4, PUBLIC_IPV6, mock_lookup
from .dns_server import ALIAS, KEY_NAME, KEY_SECRET, FakeDnsServer, UpdateReply

pytestmark = pytest.mark.usefixtures("mock_public_ips")


def _client(hass: HomeAssistant, **overrides: Any) -> pdns.PDNS:
    """Build a client of the fake server."""
    settings: dict[str, Any] = {
        "servername": "127.0.0.1",
        "alias": ALIAS,
        "username": KEY_NAME,
        "password": KEY_SECRET,
        "ttl": 120,
        "session": async_get_clientsession(hass),
    }
    return pdns.PDNS(**(settings | overrides))


@pytest.mark.parametrize("servername", ["127.0.0.1", None])
async def test_update_only_when_needed(
    hass: HomeAssistant, dns_server: FakeDnsServer, servername: str | None
) -> None:
    """Records are created once; without a server, the zone primary is used."""
    client = _client(hass, servername=servername, ip_version=IP_VERSION_BOTH)

    result = await client.async_update()

    assert result["state"] == f"good {PUBLIC_IPV4} {PUBLIC_IPV6}"
    assert result["public_ip"] == PUBLIC_IPV4
    assert result["public_ipv6"] == PUBLIC_IPV6
    assert dns_server.records == {"A": (120, PUBLIC_IPV4), "AAAA": (120, PUBLIC_IPV6)}

    result = await client.async_update()

    assert result["state"] == f"nochg {PUBLIC_IPV4} {PUBLIC_IPV6}"
    assert dns_server.updates == [{"A", "AAAA"}]


async def test_only_changed_record_is_updated(
    hass: HomeAssistant, dns_server: FakeDnsServer
) -> None:
    """A record that is already right is left untouched."""
    dns_server.records = {"A": (300, PUBLIC_IPV4), "AAAA": (300, "2606:4700::1")}

    await _client(hass, ip_version=IP_VERSION_BOTH).async_update()

    assert dns_server.updates == [{"AAAA"}]
    assert dns_server.records == {"A": (300, PUBLIC_IPV4), "AAAA": (120, PUBLIC_IPV6)}


@pytest.mark.parametrize(
    ("overrides", "reply", "error"),
    [
        ({"password": "d3Jvbmcta2V5"}, UpdateReply.ACCEPT, pdns.CannotConnect),
        ({}, UpdateReply.REFUSE, pdns.CannotConnect),
        ({}, UpdateReply.SILENT, pdns.TimeoutExpired),
        ({"alias": "home.example.net"}, UpdateReply.ACCEPT, pdns.ZoneNotFound),
        (
            {"alias": "home.example.net", "servername": None},
            UpdateReply.ACCEPT,
            pdns.ServerNotFound,
        ),
    ],
    ids=["wrong-key", "refused", "silent", "zone-not-hosted", "no-primary-server"],
)
async def test_dns_errors(
    hass: HomeAssistant,
    dns_server: FakeDnsServer,
    monkeypatch: pytest.MonkeyPatch,
    overrides: dict[str, Any],
    reply: UpdateReply,
    error: type[pdns.PDNSFailed],
) -> None:
    """Each DNS failure raises its own error and changes no record."""
    monkeypatch.setattr(pdns, "DNS_TIMEOUT", 1)
    dns_server.reply = reply

    with pytest.raises(pdns.PDNSFailed) as raised:
        await _client(hass, **overrides).async_update()

    assert type(raised.value) is error
    assert dns_server.records == {}


async def test_unsigned_success_is_rejected(
    hass: HomeAssistant, dns_server: FakeDnsServer
) -> None:
    """Security: a success that the server did not sign is never trusted."""
    dns_server.reply = UpdateReply.UNSIGNED_SUCCESS

    with pytest.raises(pdns.CannotConnect, match="Unsigned"):
        await _client(hass).async_update()


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("not an address", "Invalid"),
        (PUBLIC_IPV6, "Invalid"),
        ("192.168.1.10", "not global"),
        (PUBLIC_IPV4 + " " * 100, "too large"),
    ],
    ids=["garbage", "wrong-family", "private", "too-large"],
)
async def test_untrusted_public_ip_is_never_published(
    hass: HomeAssistant,
    dns_server: FakeDnsServer,
    aioclient_mock: AiohttpClientMocker,
    text: str,
    reason: str,
) -> None:
    """Security: an invalid lookup response stops before any DNS update."""
    aioclient_mock.clear_requests()
    mock_lookup(aioclient_mock, pdns.MYIP_CHECK_V4, text)

    with pytest.raises(pdns.DetectionFailed, match=reason):
        await _client(hass).async_update()

    assert dns_server.updates == []


@pytest.mark.parametrize(
    ("response", "error"),
    [
        ({"status": 503}, pdns.DetectionFailed),
        ({"exc": ClientError()}, pdns.DetectionFailed),
        ({"exc": TimeoutError()}, pdns.TimeoutExpired),
    ],
    ids=["status", "connection", "timeout"],
)
async def test_lookup_service_failure(
    hass: HomeAssistant,
    aioclient_mock: AiohttpClientMocker,
    response: dict[str, Any],
    error: type[pdns.PDNSFailed],
) -> None:
    """A failure of the lookup service raises an error of the integration."""
    aioclient_mock.clear_requests()
    aioclient_mock.get(pdns.MYIP_CHECK_V4, **response)

    with pytest.raises(error):
        await _client(hass).async_update()


async def test_detection_reports_each_family(
    hass: HomeAssistant,
    mock_public_ips: Callable[[str | None, str | None], None],
) -> None:
    """One failing family does not hide the address of the other."""
    mock_public_ips(PUBLIC_IPV4, None)

    result = await _client(hass, ip_version=IP_VERSION_BOTH).async_detect_public_ips()

    assert result["A"] == PUBLIC_IPV4
    assert isinstance(result["AAAA"], pdns.DetectionFailed)


@pytest.mark.parametrize(
    "overrides",
    [{"password": "s3cret-é"}, {"password": "!!!!"}, {"alias": "home..example.com"}],
    ids=["secret", "empty-secret", "alias"],
)
async def test_invalid_config_does_not_leak_secret(
    hass: HomeAssistant, overrides: dict[str, str]
) -> None:
    """Security: a malformed setting is refused without quoting the secret."""
    with pytest.raises(pdns.InvalidConfig) as raised:
        _client(hass, **overrides)

    assert overrides.get("password", KEY_SECRET) not in str(raised.value)
