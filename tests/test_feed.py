import ipaddress
import unittest
from build_feed import process

class FeedTests(unittest.TestCase):
    def test_comments_private_and_duplicates(self):
        output, stats = process('# header\n10.0.0.0/8\n1.2.3.0/24 # comment\n1.2.3.0/24\n192.168.1.1\n8.8.8.8\n', 200)
        self.assertEqual(output, ['1.2.3.0/24', '8.8.8.8/32'])
    def test_partial_exclusion(self):
        output, _ = process('172.0.0.0/8\n', 200)
        self.assertTrue(output)
        self.assertFalse(any(ipaddress.ip_network(s).overlaps(ipaddress.ip_network('172.16.0.0/12')) for s in output))
    def test_limit_and_order(self):
        output, stats = process('8.8.8.8\n9.9.9.9\n1.1.1.1\n', 2)
        self.assertEqual(output, ['8.8.8.8/32', '9.9.9.9/32'])
        self.assertTrue(stats['truncated'])
    def test_bad_source_fails(self):
        with self.assertRaises(ValueError):
            process('not-an-ip\n', 200)
    def test_limit_bounds(self):
        with self.assertRaises(ValueError):
            process('8.8.8.8\n', 257)

if __name__ == '__main__':
    unittest.main()
