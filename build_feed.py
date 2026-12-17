#!/usr/bin/env python3
"""SonicWall IPv4 verified-subset feed and non-production coverage comparisons."""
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
COMPARISON_LIMITS = (200, 225, 240, 250)

def download(url):
    req = Request(url, headers={'User-Agent': 'SonicWall-Verified-Feed/4.1'})
    with urlopen(req, timeout=45) as response:
        data = response.read(12_000_001)
    if not data or len(data) > 12_000_000:
        raise ValueError('Empty or oversized source: ' + url)
    return data.decode('utf-8-sig')

def parse_firehol(text):
    out = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if line:
            try:
                net = ip.ip_network(line, strict=True)
            except ValueError as error:
                raise ValueError('Invalid FireHOL line {}'.format(number)) from error
            if net.version == 4:
                out.append(net)
    if not out:
        raise ValueError('FireHOL returned no IPv4 entries')
    return out

def parse_spamhaus(text):
    out = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError('Invalid Spamhaus NDJSON line {}'.format(number)) from error
        if not isinstance(record, dict):
            raise ValueError('Invalid Spamhaus record {}'.format(number))
        if record.get('type') == 'metadata':
            continue
        if not isinstance(record.get('cidr'), str):
            raise ValueError('Missing CIDR at Spamhaus line {}'.format(number))
        try:
            net = ip.ip_network(record['cidr'], strict=True)
        except ValueError as error:
            raise ValueError('Invalid Spamhaus CIDR line {}'.format(number)) from error
        if net.version != 4:
            raise ValueError('Unexpected IPv6 in DROPv4')
        out.append(net)
    if not out:
        raise ValueError('Spamhaus returned no IPv4 entries')
    return out

def sanitize(networks):
    result = []
    for net in networks:
        parts = [net]
        for excluded in EXCLUDED:
            new = []
            for part in parts:
                if not part.overlaps(excluded):
                    new.append(part)
                elif part.subnet_of(excluded):
                    continue
                elif excluded.subnet_of(part):
                    new.extend(part.address_exclude(excluded))
            parts = new
        result.extend(parts)
    return list(ip.collapse_addresses(result))

def intersect(a, b):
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

def count_addresses(networks):
    return sum(n.num_addresses for n in networks)

def ranked(networks):
    return sorted(networks, key=lambda n: (-n.num_addresses, int(n.network_address)))

def comparison_report(ranked_networks, corroborated_addresses, production_limit):
    limits = sorted(set(COMPARISON_LIMITS + (production_limit,)))
    baseline = count_addresses(ranked_networks[:production_limit])
    rows = []
    for limit in limits:
        subset = ranked_networks[:limit]
        covered = count_addresses(subset)
        rows.append({
            'requested_limit': limit,
            'networks_available': len(ranked_networks),
            'networks_selected': len(subset),
            'unique_ipv4_addresses': covered,
            'additional_addresses_vs_production': covered - baseline,
            'corroborated_coverage_percent': round(100 * covered / corroborated_addresses, 4),
            'theoretical_deao_headroom_from_256': 256 - len(subset),
            'production': limit == production_limit
        })
    return {
        'note': 'Simulation only. No additional networks are published to the SonicWall.',
        'selection': 'largest disjoint exact CIDRs, no address expansion',
        'production_limit': production_limit,
        'corroborated_unique_ipv4_addresses': corroborated_addresses,
        'comparison': rows,
        'capacity_warning': '256 is a theoretical DEAO ceiling, not confirmed free capacity.'
    }

def write_atomic(path, content):
    temp = None
    try:
        with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir='.', delete=False) as file:
            temp = file.name
            file.write(content)
        os.replace(temp, path)
    finally:
        if temp and os.path.exists(temp):
            os.unlink(temp)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--max-v4', type=int, default=200)
    args = parser.parse_args()
    if not 1 <= args.max_v4 <= 256:
        parser.error('--max-v4 must be between 1 and 256')
    firehol = sanitize(parse_firehol(download(FIREHOL)))
    drop = sanitize(parse_spamhaus(download(DROP4)))
    confirmed = intersect(firehol, drop)
    if min(len(firehol), len(drop), len(confirmed)) < 100:
        raise ValueError('Unexpectedly small source; existing published feed retained')
    ordered = ranked(confirmed)
    selected = ordered[:args.max_v4]
    if not selected:
        raise ValueError('No eligible IPv4 entries')
    for net in selected:
        if any(net.overlaps(excluded) for excluded in EXCLUDED):
            raise ValueError('Excluded network in output')
    covered = count_addresses(selected)
    corroborated_addresses = count_addresses(confirmed)
    stats = {
        'policy': 'FireHOL Level 1 intersection with Spamhaus DROP; not independent corroboration',
        'selection': 'largest disjoint exact CIDRs, no expansion',
        'firehol_networks': len(firehol),
        'spamhaus_networks': len(drop),
        'corroborated_networks': len(confirmed),
        'published_networks': len(selected),
        'max_entries': args.max_v4,
        'firehol_unique_addresses': count_addresses(firehol),
        'corroborated_unique_addresses': corroborated_addresses,
        'published_unique_addresses': covered,
        'corroborated_coverage_percent': round(100 * covered / corroborated_addresses, 4),
        'firehol_coverage_percent': round(100 * covered / count_addresses(firehol), 4),
        'omitted_corrob_networks': len(confirmed) - len(selected),
        'ipv6_enabled': False
    }
    output = sorted(selected, key=lambda n: (int(n.network_address), n.prefixlen))
    report = comparison_report(ordered, corroborated_addresses, args.max_v4)
    # All sources and calculations validated before any output is replaced.
    write_atomic('firehol_level1_sonicwall.txt', chr(10).join(map(str, output)) + chr(10))
    write_atomic('feed_stats.json', json.dumps(stats, indent=2) + chr(10))
    write_atomic('coverage_comparison.json', json.dumps(report, indent=2) + chr(10))
    print(json.dumps(stats, indent=2))
    print('Coverage comparison written (simulation only).')

if __name__ == '__main__':
    main()
