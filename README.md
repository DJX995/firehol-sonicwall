# SonicWall NSA 3600: conservative IPv4 threat feed

Automated public IPv4 CIDR blocklist for **SonicOS Enhanced 6.5.5.2-28n**, hosted in GitHub and refreshed with GitHub Actions. No SonicWall security subscriptions required.

## Live feed

[Plain-text IPv4 feed](https://raw.githubusercontent.com/DJX995/firehol-sonicwall/main/firehol_level1_sonicwall.txt)

[Coverage statistics](https://github.com/DJX995/firehol-sonicwall/blob/main/feed_stats.json)

Each line is an IPv4 CIDR with **no comments or headers**, suitable for an IPv4 Dynamic External Address Group. IPv6 is **not** supported by the NSA 3600's Dynamic External Objects in this deployment and is not generated here.

## Sources and confidence

- [FireHOL Level 1](https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset)
- [Spamhaus DROP IPv4](https://www.spamhaus.org/drop/drop_v4.json)

The feed contains **only the intersection** of those two sources, after removing excluded ranges. **Important:** FireHOL Level 1 incorporates Spamhaus DROP, so overlap is **not independent verification**. The conservative selection emphasizes Spamhaus DROP-listed infrastructure, not all FireHOL threats. It is not a guarantee of malicious activity at every IP.

## Optimization and limitations

1. Validate source formats; Spamhaus is newline-delimited JSON (NDJSON).
2. Remove RFC1918, CGNAT, loopback, link-local, documentation, benchmarking, multicast, and reserved IPv4 ranges.
3. Subtract exclusions from partially overlapping CIDRs.
4. Collapse duplicate, contained, and adjacent CIDRs **only when every address in the merged range was already listed**.
5. Intersect the two feeds, then choose the largest disjoint exact CIDRs up to `--max-v4 200`.
6. Publish `firehol_level1_sonicwall.txt` and `feed_stats.json` only after source validation succeeds.

**Coverage** is measured as the number of source-listed IPv4 addresses included. This is not a risk score or the percentage of attacks blocked. Larger CIDRs can dominate the metric. No speculative `/24` broadening or other false-positive-increasing expansion is performed.

The NSA 3600 reports **Max Address Objects Base = 1024**; SonicWall's documented IP dynamic-object ceiling is **25% = 256**, subject to other objects and available capacity. We use **200** as a conservative starting budget. **Do not raise this number until you verify actual imported object counts and free capacity.** Multiple dynamic groups do not bypass the device-wide limit.

## Install or update

For an existing repository, replace `build_feed.py`, `README.md`, `.github/workflows/update.yml`, and add `tests/test_feed.py`. Keep the SHA-256-aware checkout in the workflow. Commit to `main`.

1. In GitHub, open **Actions > Update FireHOL SonicWall feed > Run workflow**.
2. Confirm a green result and review `feed_stats.json`.
3. Verify the raw text feed contains no comments and at most 200 entries.
4. On SonicWall, verify the IPv4 Dynamic External Object status remains green and the imported object count matches the file.
5. Keep your existing IPv4 deny ACLs; test rule ordering, log hits and false positives.

GitHub Actions runs at minute 17 every six hours, though scheduled runs can be delayed. Failed downloads, malformed feeds, and unexpectedly small source lists stop publication; the previous committed feed remains available. A green download indicator alone does not prove an ACL is matching traffic.

## Testing and manual generation

```bash
python -B -m unittest discover -s tests -v
python -B build_feed.py --max-v4 200
```

No third-party Python packages are required. The GitHub Actions job uses `GITHUB_TOKEN` with `contents: write` and initializes Git with `--object-format=sha256` for this SHA-256 repository. Never publish tokens or firewall management credentials.

## IPv6

**Out of scope for this repository upgrade.** IPv6 is heavily used in this environment, but SonicOS 6.5.5.2-28n on this NSA 3600 does not offer IPv6 Dynamic External Objects. IPv6 reputation blocking requires a separate, locally managed IPv6 address-object/group sync, potentially via the SonicOS API from an internal Windows server. Do not expose firewall management to the public internet for GitHub Actions.

## References

- [SonicWall Dynamic External Objects](https://www.sonicwall.com/support/knowledge-base/what-are-dynamic-external-objects-groups-and-how-can-we-configure-it/kA1VN0000000KZr0AM)
- [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)
