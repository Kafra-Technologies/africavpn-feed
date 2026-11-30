import socket
import time
import unittest

from build_feed import Check, hello_bytes, sstp_check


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
