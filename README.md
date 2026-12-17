# FireHOL + Spamhaus threat feed for SonicWall NSA 3600

Automated IPv4 CIDR feed for **SonicOS Enhanced 6.5.5.2-28n**, with a **200-entry production limit** and **read-only capacity comparisons** at 200, 225, 240 and 250 entries. GitHub Actions updates every six hours.

## Published files

- [Production IPv4 feed](https://raw.githubusercontent.com/DJX995/firehol-sonicwall/main/firehol_level1_sonicwall.txt): one IPv4 CIDR per line, no comments.
- [Production statistics](https://github.com/DJX995/firehol-sonicwall/blob/main/feed_stats.json): network and address-space counts.
- [Coverage comparison](https://github.com/DJX995/firehol-sonicwall/blob/main/coverage_comparison.json): **simulation only**. Does not change the live 200-entry feed.

## Sources and selection

- [FireHOL Level 1](https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset)
- [Spamhaus DROP IPv4](https://www.spamhaus.org/drop/drop_v4.json)

The feed selects the address-space intersection after removing private and common special-use networks. FireHOL already includes Spamhaus DROP, so this is **not independent corroboration**. Exact, disjoint CIDRs are ranked by size; no speculative aggregation or expansion is performed. Larger networks improve address-space coverage, not necessarily attack prevention. False positives remain possible.

## Device capacity

Reported **Max Address Objects Base: 1024**. The theoretical dynamic IP object ceiling is **256** (25% of base), subject to other objects and free capacity. Production stays at **200**. A simulated 225/240/250 is **not approval** to deploy those counts.

## Setup

Replace `build_feed.py`, `README.md`, `.github/workflows/update.yml` and `tests/test_feed.py` together, preserving their paths. Commit to `main`, then run **Actions > Update FireHOL SonicWall feed > Run workflow**. The workflow initializes a SHA-256 Git repository explicitly and publishes only after successful processing and tests.

Verify the SonicWall Dynamic External Address Group is green, **IP/Subnet Count = 200**, and **File Format Failure = None**. Your existing IPv4 deny ACLs and raw feed URL stay unchanged. Review ACL hits and rule priority separately.

## Interpreting comparison results

`coverage_comparison.json` reports unique listed addresses, additional addresses versus the 200-entry production selection, corroborated coverage percentage, and theoretical remaining dynamic-object headroom. These are *address-space* metrics, not attack-block rates or proof that every IP is malicious.

If a download or parser validation fails, GitHub Actions does not commit a new feed. The previously committed feed remains available. Check source freshness and errors if updates repeatedly fail.

## IPv6

IPv6 remains out of scope. The NSA 3600 does not offer IPv6 Dynamic External Objects in this deployment. A separate internal Windows Server/SonicOS API synchronization process would be required; do not expose management access publicly.
