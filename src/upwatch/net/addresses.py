"""Which IP addresses the monitor may connect to (the SSRF policy).

By default only globally routable unicast addresses are allowed. Loopback, private networks,
link-local, carrier-grade NAT, multicast, reserved ranges and cloud metadata services are
blocked. IPv6 forms that wrap an IPv4 address (mapped, 6to4, Teredo, NAT64) are judged by the
address they wrap as well, so ``::ffff:127.0.0.1`` is as blocked as ``127.0.0.1``.

``allow_networks`` in the config opens ranges explicitly (a staging box on a VPN, say). A cloud
metadata address only opens when it is listed by itself (/32 or /128): opening 169.254.0.0/16
for a device on the link does not hand out the cloud credentials at 169.254.169.254.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Sequence

type IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
type IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

METADATA_ADDRESSES: frozenset[IPAddress] = frozenset(
    ipaddress.ip_address(address)
    for address in (
        "169.254.169.254",  # AWS, GCP, Azure, OCI, DigitalOcean instance metadata
        "169.254.170.2",  # AWS ECS task metadata
        "168.63.129.16",  # Azure wire server (a public range, so is_global alone misses it)
        "100.100.100.200",  # Alibaba Cloud metadata
        "fd00:ec2::254",  # AWS metadata over IPv6
    )
)

_NAT64 = ipaddress.IPv6Network("64:ff9b::/96")
# Legacy forms Python's is_global does not catch.
_LEGACY_V6 = (
    ipaddress.IPv6Network("::/96"),  # IPv4-compatible (deprecated)
    ipaddress.IPv6Network("::ffff:0:0:0/96"),  # SIIT IPv4-translated
    ipaddress.IPv6Network("fec0::/10"),  # site-local (deprecated)
)


def parse_networks(values: Sequence[str]) -> tuple[IPNetwork, ...]:
    """Parse the ``allow_networks`` list. Host bits must be zero (10.0.0.0/8, not 10.0.0.1/8)."""
    networks: list[IPNetwork] = []
    for index, value in enumerate(values):
        try:
            networks.append(ipaddress.ip_network(value, strict=True))
        except ValueError:
            raise ValueError(
                f"allow_networks[{index}] is not a network such as 10.0.0.0/8"
            ) from None
    return tuple(networks)


def _wrapped_ipv4(address: ipaddress.IPv6Address) -> Iterable[ipaddress.IPv4Address]:
    if address.sixtofour is not None:
        yield address.sixtofour
    if address.teredo is not None:
        yield from address.teredo
    if address in _NAT64:
        yield ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)


class AddressPolicy:
    """Decides whether a resolved address may be contacted."""

    def __init__(self, allow: Sequence[IPNetwork] = ()) -> None:
        self._allow = tuple(allow)

    def allows(self, address: IPAddress) -> bool:
        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped is not None:
                return self.allows(address.ipv4_mapped)
            if not all(self.allows(inner) for inner in _wrapped_ipv4(address)):
                return False
        if address in METADATA_ADDRESSES:
            return any(
                network.prefixlen == network.max_prefixlen and address in network
                for network in self._allow
            )
        if any(address in network for network in self._allow):
            return True
        if any(address in network for network in _LEGACY_V6):
            return False
        return address.is_global and not address.is_multicast
