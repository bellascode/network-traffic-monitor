from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from typing import Iterable

IPNetwork = IPv4Network | IPv6Network


@dataclass(frozen=True)
class IPFilter:
    """Allow or block packets based on source/destination IP addresses.

    Rules:
    - If include is empty, everything is included by default.
    - If include is not empty, at least one endpoint must match include.
    - If either endpoint matches exclude, the packet is dropped.
    """

    include: tuple[IPNetwork, ...] = ()
    exclude: tuple[IPNetwork, ...] = ()

    @classmethod
    def from_strings(
        cls,
        include_values: Iterable[str] = (),
        exclude_values: Iterable[str] = (),
    ) -> "IPFilter":
        return cls(
            include=tuple(parse_networks(include_values)),
            exclude=tuple(parse_networks(exclude_values)),
        )

    def allowed(self, src_ip: str, dst_ip: str) -> bool:
        endpoints = (ip_address(src_ip), ip_address(dst_ip))

        if self.include and not any(
            _ip_in_networks(endpoint, self.include) for endpoint in endpoints
        ):
            return False

        if self.exclude and any(
            _ip_in_networks(endpoint, self.exclude) for endpoint in endpoints
        ):
            return False

        return True


def parse_networks(values: Iterable[str]) -> Iterable[IPNetwork]:
    for raw_value in values:
        value = str(raw_value).strip()
        if not value:
            continue

        try:
            # strict=False lets a single IP like "192.168.1.25" become /32.
            yield ip_network(value, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"Invalid IP/CIDR filter {value!r}. "
                "Use examples like 192.168.1.25, 192.168.1.0/24, or 2001:db8::/64."
            ) from exc


def _ip_in_networks(ip_obj, networks: tuple[IPNetwork, ...]) -> bool:
    return any(ip_obj.version == network.version and ip_obj in network for network in networks)