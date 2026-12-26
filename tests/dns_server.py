"""Minimal authoritative DNS server accepting TSIG-signed updates (RFC 2136)."""

import socket
import threading
from enum import Enum, auto
from typing import Self

import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rcode
import dns.rdatatype
import dns.rrset
import dns.tsigkeyring
import dns.update

ZONE = "example.com."
ALIAS = "home.example.com"
KEY_NAME = "test-key"
# Fake key, without base64 padding as often exported by PowerDNS
KEY_SECRET = "ZmFrZS10ZXN0LWtleQ"
# The labels are read back as an IP address: no name resolution is needed
SOA = f"127.0.0.1. admin.{ZONE} 1 3600 600 86400 60"


class UpdateReply(Enum):
    """How the server answers a correctly signed update."""

    ACCEPT = auto()
    REFUSE = auto()
    UNSIGNED_SUCCESS = auto()
    SILENT = auto()


class FakeDnsServer:
    """UDP server for one zone, running in a thread."""

    def __init__(self) -> None:
        """Bind the server to a free loopback port."""
        self.reply = UpdateReply.ACCEPT
        # Record type -> (TTL, address) of the alias
        self.records: dict[str, tuple[int, str]] = {}
        # Record types of each accepted update
        self.updates: list[set[str]] = []
        self._keyring = dns.tsigkeyring.from_text({KEY_NAME: f"{KEY_SECRET}=="})
        self._zone = dns.name.from_text(ZONE)
        self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._socket.bind(("127.0.0.1", 0))
        self.port: int = self._socket.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, name="fake-dns")

    def __enter__(self) -> Self:
        """Start the server."""
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        """Stop the server: an empty datagram ends the loop."""
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(b"", ("127.0.0.1", self.port))
        self._thread.join()
        self._socket.close()

    def _serve(self) -> None:
        while True:
            data, client = self._socket.recvfrom(65535)
            if not data:
                return
            if (response := self._handle(data)) is not None:
                self._socket.sendto(response.to_wire(), client)

    def _handle(self, data: bytes) -> dns.message.Message | None:
        try:
            request = dns.message.from_wire(data, keyring=self._keyring)
        except dns.exception.DNSException:
            # Unknown key or bad signature
            return _unsigned_reply(data, dns.rcode.NOTAUTH)
        if request.opcode() == dns.opcode.UPDATE:
            return self._handle_update(data, request)
        return self._handle_query(request)

    def _handle_update(
        self, data: bytes, request: dns.message.Message
    ) -> dns.message.Message | None:
        if self.reply is UpdateReply.SILENT:
            return None
        if self.reply is UpdateReply.UNSIGNED_SUCCESS:
            return _unsigned_reply(data, dns.rcode.NOERROR)
        if self.reply is UpdateReply.REFUSE or not request.had_tsig:
            return _unsigned_reply(data, dns.rcode.REFUSED)
        added = {
            dns.rdatatype.to_text(rrset.rdtype): (rrset.ttl, rrset[0].to_text())
            for rrset in request.sections[2]
            if not rrset.deleting
        }
        self.records.update(added)
        self.updates.append(set(added))
        return dns.message.make_response(request)

    def _handle_query(self, request: dns.message.Message) -> dns.message.Message:
        response = dns.message.make_response(request)
        response.flags |= dns.flags.AA
        question = request.question[0]
        if not question.name.is_subdomain(self._zone):
            response.set_rcode(dns.rcode.REFUSED)
            return response
        rdtype = dns.rdatatype.to_text(question.rdtype)
        soa = dns.rrset.from_text(self._zone, 60, "IN", "SOA", SOA)
        if question.name == self._zone and rdtype == "SOA":
            response.answer.append(soa)
        elif question.name == dns.name.from_text(ALIAS) and rdtype in self.records:
            ttl, address = self.records[rdtype]
            response.answer.append(
                dns.rrset.from_text(question.name, ttl, "IN", rdtype, address)
            )
        else:
            response.authority.append(soa)
        return response


def _unsigned_reply(data: bytes, rcode: dns.rcode.Rcode) -> dns.message.Message:
    """Answer an update without a TSIG signature."""
    request = dns.message.from_wire(data, keyring=False)
    response = dns.update.UpdateMessage(ZONE, id=request.id)
    response.flags |= dns.flags.QR
    response.set_rcode(rcode)
    return response
