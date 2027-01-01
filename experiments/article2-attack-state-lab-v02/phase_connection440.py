"""Passive rendezvous for one request per local TCP connection, PLAN440.

Both observations must come from trusted socket endpoints in one process.
Publish after connect and before sending. Keep the connection tuple reserved
until finish, with no deferred receives after finish. A later connection may
reuse both ports, so addresses alone cannot distinguish a delayed observation.
Tickets identify a registration, never an identity, purpose or active session.
"""
from dataclasses import dataclass
from itertools import count
from threading import Lock


Address = tuple[str, int]
Route = tuple[str, str]
Payload = tuple[int, ...]

_tickets = count(1)
_allocator = Lock()


def _address(value):
    return (type(value) is tuple and len(value) == 2 and
            type(value[0]) is str and value[0] == '127.0.0.1' and
            type(value[1]) is int and 0 < value[1] <= 65535)


def _route(value):
    return (type(value) is tuple and len(value) == 2 and
            all(type(part) is str and part for part in value))


@dataclass(slots=True)
class _Entry:
    endpoints: tuple[Address, Address]
    publication: tuple[Route, Payload] | None
    accepted: bool = False


class Registry:
    def __init__(self):
        self._lock = Lock()
        self._active: dict[tuple[Address, Address], int] = {}
        self._entries: dict[int, _Entry] = {}

    def post(self, local_addr: Address, peer_addr: Address,
             route: Route, payload: Payload) -> int:
        """Publish once. Invalid or conflicting posts leave the owner intact."""
        if not (_address(local_addr) and _address(peer_addr) and local_addr != peer_addr):
            raise ValueError('Two distinct IPv4 loopback endpoints required')
        if not _route(route):
            raise ValueError('Expected method and operation')
        if type(payload) is not tuple or any(type(x) is not int for x in payload):
            raise ValueError('Expected an immutable tuple of integers')
        key = local_addr, peer_addr
        with self._lock:
            if key in self._active or (peer_addr, local_addr) in self._active:
                raise ValueError('Connection still reserved')
            with _allocator:
                ticket = next(_tickets)
            self._entries[ticket] = _Entry(key, (route, payload))
            self._active[key] = ticket
            return ticket

    def receive(self, server_addr: Address, client_addr: Address,
                route: Route) -> tuple[int, Payload] | None:
        """Consume the publication on the first observation of this connection."""
        if not (_address(server_addr) and _address(client_addr)):
            return None
        with self._lock:
            ticket = self._active.get((client_addr, server_addr))
            if ticket is None:
                return None
            entry = self._entries[ticket]
            publication = entry.publication
            if publication is None:
                return None
            # Retain only the reservation and outcome, even on route mismatch.
            entry.publication = None
            if not _route(route) or route != publication[0]:
                return None
            entry.accepted = True
            return ticket, publication[1]

    def finish(self, ticket: int) -> bool:
        """Release only this generation. An unreceived post is cancelled."""
        if type(ticket) is not int:
            return False
        with self._lock:
            entry = self._entries.pop(ticket, None)
            if entry is None:
                return False
            del self._active[entry.endpoints]
            return entry.accepted

    def empty(self) -> bool:
        with self._lock:
            return not self._entries and not self._active
