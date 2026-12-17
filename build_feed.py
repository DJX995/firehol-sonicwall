#!/usr/bin/env python3
"""
SonicWall NSA 3600 Threat Feed Generator
Version: 3.0

Target:
    SonicWall NSA 3600
    SonicOS Enhanced 6.5.5.2-28n

Sources:
    FireHOL Level 1
    Spamhaus DROP IPv4
    Spamhaus DROP IPv6 (optional)

Features:
    - Correct Spamhaus NDJSON parsing
    - Strict IPv4 source intersection
    - IPv4 and IPv6 validation
    - RFC1918 filtering
    - Special-use network filtering
    - Lossless CIDR aggregation
    - Configurable address-object limits
    - Coverage statistics
    - Atomic output-file replacement
    - Fail-safe error handling

Python:
    3.12+

Dependencies:
    Python standard library only
"""

import argparse
import ipaddress
import json
import os
import sys
import tempfile

from pathlib import Path
from urllib.request import Request, urlopen


# ============================================================
# CONFIGURATION
# ============================================================

FIREHOL_URL = (
    "https://raw.githubusercontent.com/"
    "firehol/blocklist-ipsets/master/firehol_level1.netset"
)

SPAMHAUS_IPV4_URL = (
    "https://www.spamhaus.org/drop/drop_v4.json"
)

SPAMHAUS_IPV6_URL = (
    "https://www.spamhaus.org/drop/drop_v6.json"
)

IPV4_OUTPUT = "firehol_level1_sonicwall.txt"

IPV6_OUTPUT = "spamhaus_drop_ipv6_sonicwall.txt"

STATS_OUTPUT = "feed_stats.json"

DEFAULT_MAX_IPV4 = 200

DEFAULT_MAX_IPV6 = 25

DOWNLOAD_TIMEOUT = 45

MAX_DOWNLOAD_BYTES = 12_000_000


# ============================================================
# EXCLUDED IPv4 NETWORKS
# ============================================================

EXCLUDED_IPV4 = [
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
]


# ============================================================
# EXCLUDED IPv6 NETWORKS
# ============================================================

EXCLUDED_IPV6 = [
    ipaddress.ip_network(network)
    for network in (
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
]


# ============================================================
# LOGGING
# ============================================================

def log(message):
    print(message, flush=True)


# ============================================================
# DOWNLOAD
# ============================================================

def download_feed(url):

    log(f"Downloading: {url}")

    request = Request(
        url,
        headers={
            "User-Agent": "SonicWall-Threat-Feed/3.0",
            "Accept": "*/*",
        },
    )

    with urlopen(
        request,
        timeout=DOWNLOAD_TIMEOUT
    ) as response:

        data = response.read(
            MAX_DOWNLOAD_BYTES + 1
        )

    if len(data) > MAX_DOWNLOAD_BYTES:
        raise ValueError(
            "Downloaded feed exceeds maximum size"
        )

    if not data:
        raise ValueError(
            "Downloaded feed is empty"
        )

    return data.decode("utf-8-sig")


# ============================================================
# FIREHOL PARSER
# ============================================================

def parse_firehol(text):

    networks = []

    for line_number, raw_line in enumerate(
        text.splitlines(),
        start=1
    ):

        line = raw_line.split("#", 1)[0].strip()

        if not line:
            continue

        try:
            network = ipaddress.ip_network(
                line,
                strict=True
            )

        except ValueError as error:
            raise ValueError(
                f"Invalid FireHOL network at line "
                f"{line_number}: {line}"
            ) from error

        if network.version == 4:
            networks.append(network)

    if not networks:
        raise ValueError(
            "FireHOL contained no valid IPv4 networks"
        )

    return networks


# ============================================================
# SPAMHAUS NDJSON PARSER
# ============================================================

def parse_spamhaus(text, ip_version):

    """
    Spamhaus publishes newline-delimited JSON.

    Example:

    {"cidr":"1.10.16.0/20","sblid":"SBL256894"}

    Each line must be parsed separately.
    """

    networks = []

    for line_number, raw_line in enumerate(
        text.splitlines(),
        start=1
    ):

        line = raw_line.strip()

        if not line:
            continue

        try:
            record = json.loads(line)

        except json.JSONDecodeError as error:
            raise ValueError(
                f"Invalid Spamhaus JSON at line "
                f"{line_number}: {error}"
            ) from error

        if not isinstance(record, dict):
            raise ValueError(
                f"Unexpected Spamhaus record "
                f"at line {line_number}"
            )

        # Metadata records do not contain threat networks.
        if record.get("type") == "metadata":
            continue

        if "cidr" not in record:
            raise ValueError(
                f"Missing CIDR in Spamhaus record "
                f"at line {line_number}"
            )

        try:
            network = ipaddress.ip_network(
                record["cidr"],
                strict=True
            )

        except ValueError as error:
            raise ValueError(
                f"Invalid Spamhaus CIDR "
                f"at line {line_number}"
            ) from error

        if network.version != ip_version:
            raise ValueError(
                f"Unexpected IP version in "
                f"Spamhaus record {line_number}"
            )

        networks.append(network)

    if not networks:
        raise ValueError(
            "Spamhaus returned no usable networks"
        )

    return networks


# ============================================================
# REMOVE EXCLUDED NETWORKS
# ============================================================

def remove_excluded_networks(networks, version):

    if version == 4:
        exclusions = EXCLUDED_IPV4
    else:
        exclusions = EXCLUDED_IPV6

    results = []

    for network in networks:

        if network.version != version:
            continue

        remaining = [network]

        for excluded in exclusions:

            updated = []

            for part in remaining:

                if not part.overlaps(excluded):
                    updated.append(part)

                elif part.subnet_of(excluded):
                    continue

                elif excluded.subnet_of(part):
                    updated.extend(
                        part.address_exclude(excluded)
                    )

            remaining = updated

            if not remaining:
                break

        results.extend(remaining)

    return list(
        ipaddress.collapse_addresses(results)
    )


# ============================================================
# NETWORK INTERSECTION
# ============================================================

def intersect_networks(first, second):

    """
    Return only address space appearing in both lists.

    This never adds addresses outside either source.
    """

    results = []

    for network_a in first:

        for network_b in second:

            if not network_a.overlaps(network_b):
                continue

            if network_a.subnet_of(network_b):
                results.append(network_a)

            elif network_b.subnet_of(network_a):
                results.append(network_b)

    return list(
        ipaddress.collapse_addresses(results)
    )


# ============================================================
# CIDR OPTIMIZATION
# ============================================================

def optimize_networks(networks):

    """
    Remove duplicate and redundant networks.

    Merge adjacent networks only when the entire
    resulting network is already covered.
    """

    return list(
        ipaddress.collapse_addresses(networks)
    )


# ============================================================
# NETWORK SELECTION
# ============================================================

def select_networks(networks, maximum):

    """
    Select the largest exact source-listed networks.

    This maximizes the number of covered addresses
    within the available object budget.

    It does not infer threat severity from network size.
    """

    optimized = optimize_networks(networks)

    optimized.sort(
        key=lambda network: (
            -network.num_addresses,
            int(network.network_address),
            network.prefixlen,
        )
    )

    return optimized[:maximum]


# ============================================================
# ADDRESS COVERAGE
# ============================================================

def count_addresses(networks):

    optimized = optimize_networks(networks)

    return sum(
        network.num_addresses
        for network in optimized
    )


def calculate_coverage(selected, available):

    available_addresses = count_addresses(available)

    selected_addresses = count_addresses(selected)

    if available_addresses == 0:
        return 0.0

    return round(
        (
            selected_addresses
            / available_addresses
        ) * 100,
        4
    )


# ============================================================
# VALIDATE OUTPUT
# ============================================================

def validate_output(networks, version, maximum):

    if not networks:
        raise ValueError(
            "Refusing to publish an empty feed"
        )

    if len(networks) > maximum:
        raise ValueError(
            "Generated feed exceeds object limit"
        )

    if len(set(networks)) != len(networks):
        raise ValueError(
            "Generated feed contains duplicates"
        )

    exclusions = (
        EXCLUDED_IPV4
        if version == 4
        else EXCLUDED_IPV6
    )

    for network in networks:

        if network.version != version:
            raise ValueError(
                "Incorrect IP version in output"
            )

        for excluded in exclusions:

            if network.overlaps(excluded):
                raise ValueError(
                    f"
