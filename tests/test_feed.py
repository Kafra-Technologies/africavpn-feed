import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from build_feed import Check, Server, build_feed, main, write_if_healthy
from tests.helpers import csv, row

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
FP = "ab" * 32


def passing(hosts):
    return lambda host, port: Check(True, FP, 300) if host in hosts else Check(False, "", 0)


def raising():
    raise OSError("down")


class BuildFeed(unittest.TestCase):
    def test_keeps_passing_servers_sorted_by_country_then_score(self):
        servers = [Server("1.1.1.1", 443, "KR", 5, 10.0), Server("2.2.2.2", 443, "JP", 7, 20.0),
                   Server("3.3.3.3", 443, "JP", 9, 30.0), Server("4.4.4.4", 443, "JP", 8, 1.0)]
        feed = build_feed(servers, passing({"1.1.1.1", "2.2.2.2", "3.3.3.3"}), NOW)
        self.assertEqual(feed["v"], 1)
        self.assertEqual(feed["generated_at"], "2026-11-30T12:00:00Z")
        self.assertEqual(feed["cert"], FP)
        self.assertEqual([s["h"] for s in feed["servers"]], ["3.3.3.3", "2.2.2.2", "1.1.1.1"])
        self.assertEqual(feed["servers"][0],
                         {"h": "3.3.3.3", "p": 443, "c": "JP", "s": 9, "m": 30.0, "ms": 300})

    def test_caps_each_country(self):
        servers = [Server(f"9.9.9.{i}", 443, "JP", i, 1.0) for i in range(1, 6)]
        feed = build_feed(servers, passing({s.host for s in servers}), NOW, max_per_country=2)
        self.assertEqual([s["s"] for s in feed["servers"]], [5, 4])

    def test_drops_servers_that_present_a_different_certificate(self):
        servers = [Server(f"9.9.9.{i}", 443, "JP", i, 1.0) for i in range(1, 4)]
        odd = "cd" * 32
        feed = build_feed(servers, lambda host, port: Check(True, odd if host == "9.9.9.3" else FP, 300), NOW)
        self.assertEqual(feed["cert"], FP)
        self.assertEqual([s["h"] for s in feed["servers"]], ["9.9.9.2", "9.9.9.1"])

    def test_leaves_out_excluded_countries_without_checking_them(self):
        checked = []

        def check(host, port):
            checked.append(host)
            return Check(True, FP, 300)

        servers = [Server("1.1.1.1", 443, "RU", 9, 1.0), Server("2.2.2.2", 443, "JP", 1, 1.0)]
        feed = build_feed(servers, check, NOW)
        self.assertEqual([s["c"] for s in feed["servers"]], ["JP"])
        self.assertEqual(checked, ["2.2.2.2"])

    def test_an_empty_run_has_an_empty_certificate(self):
        feed = build_feed([], passing(set()), NOW)
        self.assertEqual((feed["cert"], feed["servers"]), ("", []))


class WriteAndMain(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.out = Path(folder.name) / "public" / "servers.json"

    def test_a_small_feed_is_not_written_and_the_old_file_stays(self):
        self.out.parent.mkdir(parents=True)
        self.out.write_text("OLD")
        self.assertFalse(write_if_healthy({"v": 1, "generated_at": "x", "servers": [{}] * 9}, self.out))
        self.assertEqual(self.out.read_text(), "OLD")

    def test_a_healthy_feed_is_written_compact(self):
        feed = {"v": 1, "generated_at": "x", "servers": [{"h": "1.1.1.1"}] * 10}
        self.assertTrue(write_if_healthy(feed, self.out))
        text = self.out.read_text()
        self.assertEqual(json.loads(text), feed)
        self.assertNotIn(": ", text)
        self.assertNotIn(", ", text)

    def test_main_writes_a_feed_from_a_good_list(self):
        rows = [row(host=f"219.100.37.{i}") for i in range(1, 13)]
        code = main(["--out", str(self.out)], fetch=lambda: csv(*rows),
                    check=lambda host, port: Check(True, FP, 300))
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(self.out.read_text())["servers"]), 12)

    def test_main_survives_a_dead_upstream(self):
        self.assertEqual(main(["--out", str(self.out)], fetch=raising), 0)
        self.assertFalse(self.out.exists())

    def test_main_rejects_an_error_page(self):
        self.assertEqual(main(["--out", str(self.out)], fetch=lambda: "<html>503</html>"), 0)
        self.assertFalse(self.out.exists())
