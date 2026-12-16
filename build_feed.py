#!/usr/bin/env python3
"""Build a bounded SonicOS 6.5 IPv4 CIDR feed from FireHOL Level 1."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen

SOURCE = 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset'
EXCLUDED = tuple(ipaddress.ip_network(s) for s in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24',
    '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15',
    '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
))

def subtract_exclusions(net):
    parts = [net]
    for excluded in EXCLUDED:
        next_parts = []
        for part in parts:
            if not part.overlaps(excluded):
                next_parts.append(part)
            elif part.subnet_of(excluded):
                continue
            elif excluded.subnet_of(part):
                next_parts.extend(part.address_exclude(excluded))
        parts = next_parts
    return parts

def process(text, limit):
    if not 1 <= limit <= 256:
        raise ValueError('MAX_ENTRIES must be between 1 and 256')
    ordered = []
    seen = set()
    source_count = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        try:
            net = ipaddress.ip_network(line, strict=False)
        except ValueError as exc:
            raise ValueError(f'Invalid source line {lineno}: {line}') from exc
        if net.version != 4:
            continue
        source_count += 1
        for part in subtract_exclusions(net):
            if part not in seen:
                seen.add(part)
                ordered.append(part)
    if not ordered:
        raise ValueError('Source produced no usable IPv4 networks')
    # Preserve original feed order; discard entries fully covered by an earlier one.
    selected = []
    for net in ordered:
        if any(net.subnet_of(prev) for prev in selected):
            continue
        selected.append(net)
        if len(selected) == limit:
            break
    if not selected:
        raise ValueError('Empty output')
    return [str(n) for n in selected], {'source_ipv4_entries': source_count, 'eligible_entries': len(ordered), 'published_entries': len(selected), 'max_entries': limit, 'truncated': len(ordered) > len(selected)}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', help='Local FireHOL input for offline tests')
    parser.add_argument('--output', default='firehol_level1_sonicwall.txt')
    parser.add_argument('--stats', default='feed_stats.json')
    parser.add_argument('--max-entries', type=int, default=int(os.getenv('MAX_ENTRIES', '200')))
    args = parser.parse_args()
    if args.input:
        text = Path(args.input).read_text(encoding='utf-8')
    else:
        req = Request(SOURCE, headers={'User-Agent': 'firehol-sonicwall-feed/1.0'})
        with urlopen(req, timeout=45) as response:
            text = response.read(10_000_000).decode('utf-8')
    output, stats = process(text, args.max_entries)
    Path(args.output).write_text('\n'.join(output) + '\n', encoding='ascii')
    Path(args.stats).write_text(json.dumps(stats, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(stats, indent=2))

if __name__ == '__main__':
    main()
