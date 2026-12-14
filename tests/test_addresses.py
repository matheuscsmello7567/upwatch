import ipaddress

import pytest

from upwatch.net.addresses import AddressPolicy, parse_networks


@pytest.mark.parametrize(
    "address",
    [
        "93.184.215.14",
        "8.8.8.8",
        "2606:4700:4700::1111",
    ],
)
def test_public_addresses_are_allowed(address: str) -> None:
    assert AddressPolicy().allows(ipaddress.ip_address(address))


@pytest.mark.parametrize(
    ("address", "why"),
    [
        ("127.0.0.1", "loopback"),
        ("127.255.255.254", "loopback"),
        ("::1", "loopback v6"),
        ("10.1.2.3", "private"),
        ("172.16.0.1", "private"),
        ("172.31.255.255", "private"),
        ("192.168.0.1", "private"),
        ("fc00::1", "unique local v6"),
        ("fd12:3456::1", "unique local v6"),
        ("169.254.10.10", "link-local"),
        ("fe80::1", "link-local v6"),
        ("100.64.0.1", "carrier-grade NAT"),
        ("0.0.0.0", "unspecified"),  # noqa: S104 - the address under test, not a bind
        ("::", "unspecified v6"),
        ("224.0.0.1", "multicast"),
        ("239.255.255.250", "multicast"),
        ("ff02::1", "multicast v6"),
        ("240.0.0.1", "reserved"),
        ("255.255.255.255", "broadcast"),
        ("192.0.2.1", "documentation"),
        ("2001:db8::1", "documentation v6"),
        ("169.254.169.254", "cloud metadata"),
        ("168.63.129.16", "Azure wire server (public range, still metadata)"),
        ("100.100.100.200", "Alibaba metadata"),
        ("fd00:ec2::254", "AWS metadata v6"),
        ("::ffff:127.0.0.1", "IPv4-mapped loopback"),
        ("::ffff:10.0.0.1", "IPv4-mapped private"),
        ("::ffff:169.254.169.254", "IPv4-mapped metadata"),
        ("2002:7f00:1::", "6to4 wrapping loopback"),
        ("2002:a9fe:a9fe::", "6to4 wrapping metadata"),
        ("2001:0:4136:e378:8000:63bf:f5ff:fffe", "Teredo wrapping a private client"),
        ("64:ff9b::7f00:1", "NAT64 wrapping loopback"),
        ("64:ff9b::a9fe:a9fe", "NAT64 wrapping metadata"),
        ("::127.0.0.1", "IPv4-compatible (deprecated)"),
        ("::5db8:d70e", "IPv4-compatible, even of a public address"),
        ("::ffff:0:a00:1", "SIIT translated"),
        ("fec0::1", "site-local (deprecated)"),
    ],
)
def test_local_private_and_metadata_addresses_are_blocked(address: str, why: str) -> None:
    assert not AddressPolicy().allows(ipaddress.ip_address(address)), why


def test_a_network_can_be_opened_explicitly() -> None:
    policy = AddressPolicy(parse_networks(["10.0.0.0/8", "::1/128"]))
    assert policy.allows(ipaddress.ip_address("10.20.30.40"))
    assert policy.allows(ipaddress.ip_address("::1"))
    assert not policy.allows(ipaddress.ip_address("192.168.1.1"))


def test_an_ipv4_mapped_address_follows_the_ipv4_allow_list() -> None:
    policy = AddressPolicy(parse_networks(["127.0.0.0/8"]))
    assert policy.allows(ipaddress.ip_address("::ffff:127.0.0.1"))


def test_opening_link_local_does_not_open_the_metadata_service() -> None:
    policy = AddressPolicy(parse_networks(["169.254.0.0/16"]))
    assert policy.allows(ipaddress.ip_address("169.254.1.1"))
    assert not policy.allows(ipaddress.ip_address("169.254.169.254"))


def test_metadata_opens_only_when_its_exact_address_is_listed() -> None:
    policy = AddressPolicy(parse_networks(["169.254.169.254/32", "168.63.129.16/32"]))
    assert policy.allows(ipaddress.ip_address("169.254.169.254"))
    assert policy.allows(ipaddress.ip_address("168.63.129.16"))


def test_a_wrapped_address_needs_the_wrapped_network_open() -> None:
    policy = AddressPolicy(parse_networks(["2002::/16"]))
    assert not policy.allows(ipaddress.ip_address("2002:7f00:1::"))
    assert policy.allows(ipaddress.ip_address("2002:5db8:d70e::"))


@pytest.mark.parametrize("bad", ["10.0.0.1/8", "not-a-network", "10.0.0.0/33", ""])
def test_invalid_networks_are_refused(bad: str) -> None:
    with pytest.raises(ValueError, match="allow_networks"):
        parse_networks([bad])
