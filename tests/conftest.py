"""Shared fixtures: no test reaches a real network service."""

from asyncio import StreamReader
from collections.abc import Callable, Iterator
from functools import cached_property

import dns.resolver
import pytest
from homeassistant.const import CONF_PASSWORD, CONF_USERNAME
from homeassistant.core import HomeAssistant
from pytest_homeassistant.common import MockConfigEntry
from pytest_homeassistant.test_util.aiohttp import (
    AiohttpClientMocker,
    AiohttpClientMockResponse,
)
from yarl import URL

from custom_components.pdns import pdns
from custom_components.pdns.const import (
    CONF_ALIAS,
    CONF_IP_VERSION,
    CONF_PDNSSRV,
    CONF_TSIG_ALGORITHM,
    CONF_TTL,
    DOMAIN,
    IP_VERSION_V4,
)

from .dns_server import ALIAS, KEY_NAME, KEY_SECRET, FakeDnsServer

PUBLIC_IPV4 = "93.184.216.34"
PUBLIC_IPV6 = "2606:2800:220:1::1"


class _StreamedResponse(AiohttpClientMockResponse):
    """Response read in chunks: the original restarts at each read."""

    @cached_property
    def content(self) -> StreamReader:
        """Return the same stream at each access."""
        return super().content


def mock_lookup(aioclient_mock: AiohttpClientMocker, url: str, text: str) -> None:
    """Answer a public IP lookup with a text."""

    async def _respond(method: str, url: URL, data: object) -> _StreamedResponse:
        return _StreamedResponse(method, url, text=text)

    aioclient_mock.get(url, side_effect=_respond)


@pytest.fixture
def dns_server(
    socket_enabled: None, monkeypatch: pytest.MonkeyPatch
) -> Iterator[FakeDnsServer]:
    """Run a DNS server on the loopback and send every DNS query to it."""
    with FakeDnsServer() as server:

        class LoopbackResolver(dns.resolver.Resolver):
            """Resolver using the fake server, also as the system resolver."""

            def __init__(self, filename: str = "", configure: bool = True) -> None:
                super().__init__(configure=False)
                self.port = server.port
                if configure:
                    self.nameservers = ["127.0.0.1"]

        monkeypatch.setattr(dns.resolver, "Resolver", LoopbackResolver)
        monkeypatch.setattr(pdns, "DNS_PORT", server.port)
        yield server


@pytest.fixture
def mock_public_ips(
    aioclient_mock: AiohttpClientMocker,
) -> Callable[[str | None, str | None], None]:
    """Return a function that sets the detected addresses (None: failure)."""

    def _set(ipv4: str | None, ipv6: str | None) -> None:
        aioclient_mock.clear_requests()
        for url, address in (
            (pdns.MYIP_CHECK_V4, ipv4),
            (pdns.MYIP_CHECK_V6, ipv6),
        ):
            if address is None:
                aioclient_mock.get(url, status=503)
            else:
                mock_lookup(aioclient_mock, url, f"{address}\n")

    _set(PUBLIC_IPV4, PUBLIC_IPV6)
    return _set


@pytest.fixture
def entry_data() -> dict[str, str | int]:
    """Return the settings of an IPv4 entry."""
    return {
        CONF_PDNSSRV: "127.0.0.1",
        CONF_ALIAS: ALIAS,
        CONF_USERNAME: KEY_NAME,
        CONF_PASSWORD: KEY_SECRET,
        CONF_TSIG_ALGORITHM: "hmac-sha256",
        CONF_TTL: 120,
        CONF_IP_VERSION: IP_VERSION_V4,
    }


@pytest.fixture
def config_entry(
    hass: HomeAssistant, entry_data: dict[str, str | int]
) -> MockConfigEntry:
    """Return an IPv4 entry added to Home Assistant, not set up."""
    entry = MockConfigEntry(domain=DOMAIN, title=f"PowerDNS ({ALIAS})", data=entry_data)
    entry.add_to_hass(hass)
    return entry
