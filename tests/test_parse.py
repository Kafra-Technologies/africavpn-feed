import unittest

from build_feed import Server, parse_csv
from tests.helpers import csv, row


class ParseCsv(unittest.TestCase):
    def test_reads_fields(self):
        [server] = parse_csv(csv(row()))
        self.assertEqual(server, Server(host="219.100.37.5", port=443, country="JP",
                                        score=2500000, mbps=264.0))

    def test_skips_what_it_cannot_use(self):
        broken = row(host="219.100.37.6").rsplit(",", 1)[0] + ",!!!not-base64!!!"
        text = csv(row(proto="udp"), "too,short", broken, row(cc="Japan"), row(score="x"))
        self.assertEqual(parse_csv(text), [])

    def test_drops_addresses_that_are_not_public_ipv4(self):
        for host in ("10.0.0.1", "127.0.0.1", "192.168.1.1", "169.254.1.1",
                     "0.0.0.0", "example.com", "::1"):
            self.assertEqual(parse_csv(csv(row(host=host))), [], host)
        for port in (0, 70000):
            self.assertEqual(parse_csv(csv(row(port=port))), [], port)

    def test_keeps_the_first_of_duplicates(self):
        servers = parse_csv(csv(row(score=5), row(score=9), row(port=995)))
        self.assertEqual([(s.port, s.score) for s in servers], [(443, 5), (995, 2500000)])

    def test_commas_in_operator_and_message_do_not_shift_fields(self):
        [server] = parse_csv(csv(row(operator="Acme, Inc", message="hi, there")))
        self.assertEqual((server.country, server.port), ("JP", 443))

    def test_country_codes_are_upper_case(self):
        [server] = parse_csv(csv(row(cc="jp")))
        self.assertEqual(server.country, "JP")
