#!/usr/bin/env python3
"""Conservative, losslessly optimized IPv4 feed for SonicOS 6.5.

FireHOL Level 1 AND Spamhaus DROP intersection. IPv6 intentionally out of scope.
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
EXCLUDED = [ip.ip_network(s) for s in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
    '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15',
    '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4'
)]

def download(url):
    request = Request(url, headers={'User-Agent': 'SonicWall-Verified-Feed/4.0'})
    with urlopen(request, timeout=45) as response:
        data = response.read(12_000_001)
    if not data or len(data) > 12_000_000:
        raise ValueError('Source empty or too large: ' + url)
    return data.decode('utf-8-sig')

def parse_firehol(text):
    result = []
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.split('#', 1)[0].strip()
        if value:
            try:
                net = ip.ip_network(value, strict=True)
            except ValueError as error:
                raise ValueError('Invalid FireHOL CIDR at line {}'.format(number)) from error
            if net.version == 4:
                result.append(net)
    if not result:
        raise ValueError('No FireHOL IPv4 entries')
    return result

def parse_spamhaus(text):
    result = []
    for number, raw in enumerate(text.splitlines(), 1):
        value = raw.strip()
        if not value:
            continue
        try:
            row = json.loads(value)
        except json.JSONDecodeError as error:
            raise ValueError('Malformed Spamhaus NDJSON line {}'.format(number)) from error
        if not isinstance(row, dict):
            raise ValueError('Unexpected Spamhaus row {}'.format(number))
        if row.get('type') == 'metadata':
            continue
        if not isinstance(row.get('cidr'), str):
            raise ValueError('Missing Spamhaus CIDR line {}'.format(number))
        try:
            net = ip.ip_network(row['cidr'], strict=True)
        except ValueError as error:
            raise ValueError('Invalid Spamhaus CIDR line {}'.format(number)) from error
        if net.version != 4:
            raise ValueError('Unexpected IPv6 in DROPv4')
        result.append(net)
    if not result:
        raise ValueError('No Spamhaus IPv4 entries')
    return result

def sanitize(networks):
    result = []
    for network in networks:
        parts = [network]
        for excluded in EXCLUDED:
            new = []
            for part in parts:
                if not part.overlaps(excluded):
                    new.append(part)
                elif part.subnet_of(excluded):
                    pass
                elif excluded.subnet_of(part):
                    new.extend(part.address_exclude(excluded))
            parts = new
        result.extend(parts)
    return list(ip.collapse_addresses(result))

def intersect(a, b):
    # Both lists are collapsed; intersection never expands either source.
    a = sorted(a, key=lambda n: int(n.network_address))
    b = sorted(b, key=lambda n: int(n.network_address))
    out = []
    i = j = 0
    while i < len(a) and j < len(b):
        x, y = a[i], b[j]
        if x.overlaps(y):
            out.append(x if x.subnet_of(y) else y)
        if int(x.broadcast_address) <= int(y.broadcast_address):
            i += 1
        else:
            j += 1
    return list(ip.collapse_addresses(out))

def address_count(networks):
    return sum(n.num_addresses for n in networks)

def select(networks, maximum):
    # With disjoint CIDRs and an object-count constraint, largest-first maximizes
    # exact listed IP-space coverage; it is NOT a risk/severity ranking.
    return sorted(networks, key=lambda n: (-n.num_addresses, int(n.network_address)))[:maximum]

def text(networks):
    ordered = sorted(networks, key=lambda n: (int(n.network_address), n.prefixlen))
    return chr(10).join(str(n) for n in ordered) + chr(10)

def write_atomic(filename, content):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir='.', delete=False) as f:
            tmp = f.name
            f.write(content)
        os.replace(tmp, filename)
    finally:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--max-v4', type=int, default=200)
    args = parser.parse_args()
    if not 1 <= args.max_v4 <= 256:
        parser.error('IPv4 limit must be 1..256; confirm firewall headroom before increasing')
    firehol = sanitize(parse_firehol(download(FIREHOL)))
    drop = sanitize(parse_spamhaus(download(DROP4)))
    confirmed = intersect(firehol, drop)
    chosen = select(confirmed, args.max_v4)
    if not chosen:
        raise ValueError('No confirmed networks; existing feed retained')
    for n in chosen:
        if any(n.overlaps(x) for x in EXCLUDED):
            raise ValueError('Excluded address leaked into output')
        if not any(n.subnet_of(x) for x in confirmed):
            raise ValueError('Selected network not in confirmed set')
    confirmed_ips = address_count(confirmed)
    chosen_ips = address_count(chosen)
    stats = {
        'policy': 'FireHOL Level 1 intersection with Spamhaus DROP; not independent corroboration',
        'selection': 'largest disjoint exact CIDRs, no expansion',
        'firehol_networks': len(firehol),
        'spamhaus_networks': len(drop),
        'corroborated_networks': len(confirmed),
        'published_networks': len(chosen),
        'max_entries': args.max_v4,
        'firehol_unique_addresses': address_count(firehol),
        'corroborated_unique_addresses': confirmed_ips,
        'published_unique_addresses': chosen_ips,
        'corroborated_coverage_percent': round(100 * chosen_ips / confirmed_ips, 4),
        'firehol_coverage_percent': round(100 * chosen_ips / address_count(firehol), 4),
        'omitted_corrob_networks': len(confirmed) - len(chosen),
        'ipv6_enabled': False
    }
    # Fail before publishing if source unexpectedly shrinks; keep previous feed.
    if len(firehol) < 100 or len(drop) < 100 or len(confirmed) < 100:
        raise ValueError('Unexpectedly small source; refusing to replace feed')
    write_atomic('firehol_level1_sonicwall.txt', text(chosen))
    write_atomic('feed_stats.json', json.dumps(stats, indent=2) + chr(10))
    print(json.dumps(stats, indent=2))

if __name__ == '__main__':
    main()
