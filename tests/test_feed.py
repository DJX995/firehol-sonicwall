import ipaddress as ip
import unittest
from build_feed import parse_spamhaus, sanitize, intersect, ranked, comparison_report

class FeedTests(unittest.TestCase):
    def test_ndjson(self):
        self.assertEqual(len(parse_spamhaus('{"cidr":"8.8.8.0/24"}\n{"type":"metadata"}\n')), 1)
    def test_exclusion(self):
        self.assertEqual(sanitize([ip.ip_network('10.0.0.0/8')]), [])
    def test_intersection(self):
        self.assertEqual(intersect([ip.ip_network('8.8.0.0/16')], [ip.ip_network('8.8.8.0/24')]), [ip.ip_network('8.8.8.0/24')])
    def test_comparison(self):
        networks = ranked([ip.ip_network('8.8.8.0/24'), ip.ip_network('9.9.9.0/24')])
        report = comparison_report(networks, 512, 1)
        rows = {r['requested_limit']:r for r in report['comparison']}
        self.assertEqual(rows[1]['unique_ipv4_addresses'],256)
        self.assertEqual(rows[200]['additional_addresses_vs_production'],256)
        self.assertEqual(rows[200]['networks_selected'],2)

if __name__ == '__main__': unittest.main()
