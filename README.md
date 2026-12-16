# SonicWall NSA 3600 verified threat feed v2

Replace `build_feed.py` and `.github/workflows/update.yml` in your existing SHA-256 repository. Keep the existing feed URL and SonicWall ACLs.

The IPv4 output prioritizes networks corroborated by both FireHOL Level 1 and Spamhaus DROP, selecting only addresses appearing in both sources. Entries are prioritized by exact address coverage, without adding unlisted addresses. The output may contain fewer than 200 networks.

IPv6 generation is disabled by default because dynamic IPv6 address group support and available object capacity on SonicOS 6.5.5.2-28n are unverified. For a separate *manual testing only* IPv6 file, run `python build_feed.py --max-v4 200 --enable-ipv6 --max-v6 25`. The workflow does NOT publish an IPv6 file by default. Do not configure an IPv6 DEAG without testing compatibility and capacity. Existing IPv6 firewall policy remains essential.

Output: `firehol_level1_sonicwall.txt` (same URL), `feed_stats.json`, optionally `spamhaus_drop_ipv6_sonicwall.txt`.

Source URLs:
- https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset
- https://www.spamhaus.org/drop/drop_v4.json
- https://www.spamhaus.org/drop/drop_v6.json

The job fails closed if required sources cannot be downloaded or parsed. The previously published feed remains available. Validate changes before enabling production block rules; investigate false positives.
