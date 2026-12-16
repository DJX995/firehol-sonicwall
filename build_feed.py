#!/usr/bin/env python3
"""High-confidence, bounded SonicWall feeds. Standard library only."""
import argparse
import ipaddress as ip
import json
from pathlib import Path
from urllib.request import Request, urlopen

URLS={'firehol':'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset','drop4':'https://www.spamhaus.org/drop/drop_v4.json','drop6':'https://www.spamhaus.org/drop/drop_v6.json'}
EX4=[ip.ip_network(s) for s in ('0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4')]
EX6=[ip.ip_network(s) for s in ('::/128','::1/128','::ffff:0:0/96','64:ff9b:1::/48','100::/64','2001:db8::/32','fc00::/7','fe80::/10','ff00::/8')]
def fetch(url):
    with urlopen(Request(url,headers={'User-Agent':'SonicWall-Feed-Builder/2.0'}),timeout=45) as r:
        return r.read(12_000_000).decode('utf-8')
def parse_firehol(text):
    out=[]
    for line in text.splitlines():
        line=line.split('#',1)[0].strip()
        if line: out.append(ip.ip_network(line,strict=True))
    return out
def parse_drop(text,version):
    data=json.loads(text)
    if not isinstance(data,list): raise ValueError('Unexpected Spamhaus JSON structure')
    result=[]
    for row in data:
        if not isinstance(row,dict) or 'cidr' not in row: raise ValueError('Missing cidr in Spamhaus record')
        n=ip.ip_network(row['cidr'],strict=True)
        if n.version!=version: raise ValueError('Wrong IP family in Spamhaus feed')
        result.append(n)
    return result
def sanitize(networks,version):
    excluded=EX4 if version==4 else EX6
    pieces=[]
    for n in networks:
        if n.version!=version: continue
        parts=[n]
        for e in excluded:
            new=[]
            for p in parts:
                if not p.overlaps(e): new.append(p)
                elif p.subnet_of(e): pass
                elif e.subnet_of(p): new.extend(p.address_exclude(e))
            parts=new
        pieces.extend(parts)
    return list(ip.collapse_addresses(pieces))
def intersection(a,b):
    out=[]
    for x in a:
        for y in b:
            if x.overlaps(y): out.append(x if x.subnet_of(y) else y)
    return list(ip.collapse_addresses(out))
def coverage(nets): return sum(n.num_addresses for n in ip.collapse_addresses(nets))
def choose(priority,secondary,limit):
    # Select disjoint priority networks first; then remaining coverage, no invented IPs.
    selected=[]
    for group in (priority,secondary):
        remaining=list(ip.collapse_addresses(group))
        remaining.sort(key=lambda n:(-n.num_addresses,int(n.network_address)))
        for n in remaining:
            if len(selected)>=limit: break
            if any(n.subnet_of(s) for s in selected): continue
            selected.append(n)
    return selected

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--max-v4',type=int,default=200)
    p.add_argument('--max-v6',type=int,default=0)
    p.add_argument('--enable-ipv6',action='store_true')
    a=p.parse_args()
    if not 1<=a.max_v4<=256: raise ValueError('IPv4 limit must be 1..256')
    if not 0<=a.max_v6<=256: raise ValueError('IPv6 limit must be 0..256')
    f=sanitize(parse_firehol(fetch(URLS['firehol'])),4)
    d4=sanitize(parse_drop(fetch(URLS['drop4']),4),4)
    # Intersection only: every priority IPv4 address must appear in BOTH sources.
    confirmed=intersection(f,d4)
    selected=choose(confirmed,[],a.max_v4)
    if not selected: raise ValueError('Empty IPv4 feed; refusing publish')
    # Canonical, deterministic output; maintain original filename and URL.
    selected.sort(key=lambda n:(int(n.network_address),n.prefixlen))
    Path('firehol_level1_sonicwall.txt').write_text(''.join(str(n)+'\n' for n in selected),encoding='ascii')
    stats={'selection':'Strict intersection of FireHOL Level 1 and Spamhaus DROP','ipv4_entries':len(selected),'ipv4_source_unique_addresses':coverage(f),'ipv4_published_unique_addresses':coverage(selected),'ipv4_drop_corroborated_entries':len(confirmed),'ipv4_max_entries':a.max_v4,'ipv6_enabled':a.enable_ipv6}
    if a.enable_ipv6:
        if a.max_v6<1: raise ValueError('Set --max-v6 when enabling IPv6')
        d6=sanitize(parse_drop(fetch(URLS['drop6']),6),6)
        chosen=choose(d6,[],a.max_v6)
        if not chosen: raise ValueError('Empty IPv6 DROP feed; refusing publish')
        chosen.sort(key=lambda n:(int(n.network_address),n.prefixlen))
        Path('spamhaus_drop_ipv6_sonicwall.txt').write_text(''.join(str(n)+'\n' for n in chosen),encoding='ascii')
        stats.update(ipv6_entries=len(chosen),ipv6_source_unique_addresses=coverage(d6),ipv6_published_unique_addresses=coverage(chosen))
    Path('feed_stats.json').write_text(json.dumps(stats,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(stats,indent=2))
if __name__=='__main__': main()
