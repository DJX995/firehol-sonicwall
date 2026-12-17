import ipaddress as ip
import unittest
from build_feed import parse_spamhaus, sanitize, intersect, select, text

class FeedTests(unittest.TestCase):
    def test_ndjson(self):
        self.assertEqual(len(parse_spamhaus('{"cidr":"8.8.8.0/24"}\n{"type":"metadata","records":1}\n')),1)
    def test_private_subtraction(self):
        self.assertFalse(sanitize([ip.ip_network('10.0.0.0/8')]))
        self.assertTrue(all(not n.overlaps(ip.ip_network('172.16.0.0/12')) for n in sanitize([ip.ip_network('172.0.0.0/8')])))
    def test_intersection(self):
        a=[ip.ip_network('8.8.0.0/16')]
        b=[ip.ip_network('8.8.8.0/24')]
        self.assertEqual(intersect(a,b),b)
    def test_lossless_aggregation(self):
        self.assertEqual(sanitize([ip.ip_network('8.8.8.0/25'),ip.ip_network('8.8.8.128/25')]),[ip.ip_network('8.8.8.0/24')])
    def test_largest_first(self):
        n=[ip.ip_network('8.8.8.8/32'),ip.ip_network('9.9.0.0/16')]
        self.assertEqual(select(n,1),[n[1]])
    def test_format(self):
        self.assertEqual(text([ip.ip_network('8.8.8.0/24')]),'8.8.8.0/24\n')

if __name__ == '__main__': unittest.main()
