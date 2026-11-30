import socket
import time
import unittest

from build_feed import Check, hello_bytes, read_first_line, sstp_check


class SstpCheck(unittest.TestCase):
    def test_hello_is_the_sstp_opening_request(self):
        text = hello_bytes("1.2.3.4").decode()
        self.assertTrue(text.startswith(
            "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n"))
        self.assertIn("Host: 1.2.3.4\r\n", text)
        self.assertIn("Content-Length: 18446744073709551615\r\n", text)
        self.assertIn("SSTPCORRELATIONID: {", text)
        self.assertTrue(text.endswith("\r\n\r\n"))

    def test_a_refused_port_is_not_ok(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        self.assertEqual(sstp_check("127.0.0.1", port, timeout=1.0),
                         Check(ok=False, fingerprint="", ms=0))

    def test_a_silent_server_gives_up_within_the_timeout(self):
        server = socket.create_server(("127.0.0.1", 0))
        self.addCleanup(server.close)
        started = time.monotonic()
        result = sstp_check("127.0.0.1", server.getsockname()[1], timeout=1.0)
        self.assertEqual(result, Check(ok=False, fingerprint="", ms=0))
        self.assertLess(time.monotonic() - started, 3.0)

    def test_a_dripping_server_gives_up_at_the_deadline(self):
        def drip(size, seconds):
            time.sleep(0.1)
            return b"H"

        started = time.monotonic()
        with self.assertRaises(OSError):  # sstp_check turns any OSError into a failed check
            read_first_line(drip, deadline=started + 1.0)
        self.assertLess(time.monotonic() - started, 1.5)

    def test_the_reader_never_waits_past_the_deadline(self):
        waits = []

        def drip(size, seconds):
            waits.append(seconds)
            time.sleep(0.05)
            return b"H"

        deadline = time.monotonic() + 0.3
        with self.assertRaises(OSError):
            read_first_line(drip, deadline=deadline)
        self.assertTrue(all(0 < w <= 0.3 for w in waits), waits)

    def test_the_reader_returns_the_first_line(self):
        chunks = [b"HTTP/1.1 2", b"00 OK\r\nrest"]
        line = read_first_line(lambda size, seconds: chunks.pop(0), deadline=time.monotonic() + 1.0)
        self.assertEqual(line, "HTTP/1.1 200 OK")
