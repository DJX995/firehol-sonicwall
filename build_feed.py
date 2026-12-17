#!/usr/bin/env python3
"""Generate a bounded SonicWall IPv4 threat feed from FireHOL and Spamhaus.

IPv4 output requires both sources to list the address space. IPv6 is optional
and is NOT enabled by the existing GitHub Actions workflow.
"""
import argparse
import ipaddress as ip
import json
import os
import tempfile
from pathlib import Path
from urllib.request import Request, urlopen

FIREHOL = 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset'
DROP4 = 'https://www.spamhaus.org/drop/drop_v4.json'
DROP6 = 'https://www.spamhaus.org/drop/drop_v6.json'
EX4 = [ip.ip_network(s) for s in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
    '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15',
    '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4'
)]
EX6 = [ip.ip_network(s) for s in (
    '::/128', '::1/128', '::ffff:0:0/96', '64:ff9b:1::/48',
    '100::/64', '2001:db8::/32', 'fc00::/7', 'fe80::/10', 'ff00::/8'
)]


def download(url):
    request = Request(url, headers={'User-Agent': 'SonicWall-Feed-Builder/3.1'})
    with urlopen(request, timeout=45) as response:
        data = response.read(12_000_001)
    if not data or len(data) > 12_000_000:
        raise ValueError('Empty or oversized source: ' + url)
    return data.decode('utf-8-sig')


def parse_firehol(text):
    result = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        try:
            network = ip.ip_network(line, strict=True)
        except ValueError as error:
            raise ValueError('Invalid FireHOL line {}: {}'.format(number, line)) from error
        if network.version == 4:
            result.append(network)
    if not result:
        raise ValueError('FireHOL returned no IPv4 networks')
    return result


def parse_spamhaus(text, version):
    """Spamhaus DROP is NDJSON: one JSON object per line."""
    result = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError('Invalid Spamhaus JSON at line {}'.format(number)) from error
        if not isinstance(record, dict):
            raise ValueError('Unexpected Spamhaus record at line {}'.format(number))
        if record.get('type') == 'metadata':
            continue
        if 'cidr' not in record:
            raise ValueError('Missing Spamhaus CIDR at line {}'.format(number))
        try:
            network = ip.ip_network(record['cidr'], strict=True)
        except (ValueError, TypeError) as error:
            raise ValueError('Invalid Spamhaus CIDR at line {}'.format(number)) from error
        if network.version != version:
            raise ValueError('Unexpected Spamhaus IP version at line {}'.format(number))
        result.append(network)
    if not result:
        raise ValueError('Spamhaus returned no networks')
    return result


def sanitize(networks, version):
    exclusions = EX4 if version == 4 else EX6
    output = []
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
                    updated.extend(part.address_exclude(excluded))
            remaining = updated
            if not remaining:
                break
        output.extend(remaining)
    return list(ip.collapse_addresses(output))


def intersection(first, second):
    result = []
    for a in first:
        for b in second:
            if a.overlaps(b):
                result.append(a if a.subnet_of(b) else b)
    return list(ip.collapse_addresses(result))


def select(networks, maximum):
    # All selected ranges are exactly listed source address space.
    collapsed = list(ip.collapse_addresses(networks))
    collapsed.sort(key=lambda n: (-n.num_addresses, int(n.network_address)))
    return collapsed[:maximum]


def count_addresses(networks):
    return sum(n.num_addresses for n in ip.collapse_addresses(networks))


def format_feed(networks):
    ordered = sorted(networks, key=lambda n: (int(n.network_address), n.prefixlen))
    return chr(10).join(map(str, ordered)) + chr(10)


def atomic_write(path, content):
    destination = Path(path)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=destination.parent,
                                         prefix='.feed-', delete=False) as handle:
            temporary = handle.name
            handle.write(content)
        os.replace(temporary, destination)
    finally:
        if temporary and os.path.exists(temporary):
            os.unlink(temporary)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--max-v4', type=int, default=200)
    parser.add_argument('--max-v6', type=int, default=25)
    parser.add_argument('--enable-ipv6', action='store_true')
    args = parser.parse_args()
    if not 1 <= args.max_v4 <= 256 or not 1 <= args.max_v6 <= 256:
        parser.error('Entry limits must be between 1 and 256')

    print('Downloading FireHOL Level 1 and Spamhaus DROP IPv4...', flush=True)
    firehol = sanitize(parse_firehol(download(FIREHOL)), 4)
    drop4 = sanitize(parse_spamhaus(download(DROP4), 4), 4)
    corroborated = intersection(firehol, drop4)
    selected4 = select(corroborated, args.max_v4)
    if not selected4:
        raise ValueError('No corroborated IPv4 networks; refusing to publish')

    stats = {
        'selection_policy': 'FireHOL Level 1 intersection with Spamhaus DROP IPv4',
        'firehol_networks': len(firehol),
        'spamhaus_ipv4_networks': len(drop4),
        'corroborated_ipv4_networks': len(corroborated),
        'published_ipv4_networks': len(selected4),
        'ipv4_maximum': args.max_v4,
        'firehol_unique_addresses': count_addresses(firehol),
        'corroborated_unique_addresses': count_addresses(corroborated),
        'published_unique_addresses': count_addresses(selected4),
        'ipv6_enabled': args.enable_ipv6
    }
    content6 = None
    if args.enable_ipv6:
        print('Downloading Spamhaus DROP IPv6...', flush=True)
        drop6 = sanitize(parse_spamhaus(download(DROP6), 6), 6)
        selected6 = select(drop6, args.max_v6)
        if not selected6:
            raise ValueError('No IPv6 networks; refusing to publish')
        content6 = format_feed(selected6)
        stats['ipv6_source_networks'] = len(drop6)
        stats['published_ipv6_networks'] = len(selected6)
        stats['ipv6_maximum'] = args.max_v6

    # All downloads, parsing and selection finish before writing any files.
    atomic_write('firehol_level1_sonicwall.txt', format_feed(selected4))
    if content6 is not None:
        atomic_write('spamhaus_drop_ipv6_sonicwall.txt', content6)
    atomic_write('feed_stats.json', json.dumps(stats, indent=2) + chr(10))
    print(json.dumps(stats, indent=2), flush=True)


if __name__ == '__main__':
    main()
