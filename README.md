# FireHOL Level 1 for SonicWall NSA 3600 (SonicOS 6.5)

Public GitHub Actions pipeline producing a plain-text IPv4 CIDR feed for SonicWall Dynamic External Address Groups.

## Capacity

With **Max Address Objects Base = 1024**, SonicWall's documented 25% IP dynamic-object ceiling is **256**. This repository defaults to **200** entries for headroom, but available capacity may be lower due to other address objects and dynamic groups. Do not increase above 256 without verifying the device's actual limits.

**Warning:** A 200-entry subset is NOT the complete FireHOL Level 1 feed. It is not a risk-ranked selection and must not be represented as full FireHOL coverage. The source order is retained, with exact duplicates and entries wholly covered by earlier entries removed. CIDRs are NOT merged across gaps, and no extra IPs are blocked.

## Setup

1. Create a **public** GitHub repository and upload all files, preserving `.github/workflows/update.yml`.
2. In repository **Settings > Actions > General > Workflow permissions**, allow **Read and write permissions** (or grant a fine-grained token with Contents: write and modify the workflow).
3. In **Actions**, select **Update FireHOL SonicWall feed** and choose **Run workflow**.
4. Confirm `firehol_level1_sonicwall.txt` and `feed_stats.json` appear on the default branch.
5. In SonicOS 6.5, navigate to **MANAGE > Policies > Objects > Dynamic External Objects**, create a Dynamic External Address Group using the feed URL below, and set periodic refresh. Interface labels may vary.
6. Apply the resulting group to a suitable **WAN-to-LAN deny access rule** with correct rule ordering; creating a group alone does not block traffic.
7. Check the Dynamic External Objects download status, count of imported objects, and logs. Test with a non-production rule before enabling broad blocking.

### Feed URL

Replace `OWNER` and `REPO` with your GitHub username/organization and repository name:

`https://raw.githubusercontent.com/OWNER/REPO/main/firehol_level1_sonicwall.txt`

If your default branch is not `main`, change that portion. GitHub Raw requires modern TLS; SonicOS 6.5.5.2-28n may fail the handshake. The GitHub Action cannot fix the firewall's TLS client. If it fails, use an HTTPS server/reverse proxy configured for a cipher suite the firewall supports, after confirming TLS requirements and safe hosting. Never disable TLS certificate verification merely to make the feed work.

## What is filtered

- Blank lines, comments and invalid source entries (invalid entries cause the run to fail, retaining the previous published feed).
- RFC1918 private ranges, plus common special-use IPv4 ranges: unspecified, CGNAT, loopback, link-local, protocol assignments, documentation, benchmarking, multicast, and reserved high space.
- IPv6 entries.
- Exact duplicate networks and networks fully contained by an earlier published network.

A source network partially overlapping an excluded range is split so excluded IPs are never included. Other globally assigned special-purpose IPv4 blocks are not exhaustively filtered; review local policy before deployment.

## Updates

GitHub Actions runs every 6 hours at minute 17 and supports manual runs. It fetches the FireHOL feed, validates it, and commits the feed and statistics only if changed. Failures leave the last published feed intact. Scheduled GitHub Actions may be delayed or disabled after inactivity.

## Local verification

`python -m unittest discover -s tests -v`

`python build_feed.py --max-entries 200`

No third-party Python dependencies are required.

## Sources

- FireHOL Level 1: https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset
- SonicWall dynamic objects: https://www.sonicwall.com/support/knowledge-base/what-are-dynamic-external-objects-groups-and-how-can-we-configure-it/kA1VN0000000KZr0AM
