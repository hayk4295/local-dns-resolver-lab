import json
import queue
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from dns_lab import HEADER, answer, encode_name, load_zone, read_question

HERE = Path(__file__).resolve().parent
ZONE = HERE / "zone.example.json"


def packet(name, kind=1, qclass=1, flags=0):
    return HEADER.pack(6789, flags, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", kind, qclass)


class ProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.config = load_zone(ZONE)

    def exchange(self, name, **kwargs):
        return answer(packet(name, **kwargs), *self.config)

    def test_ipv4_answer_copies_question_and_preserves_query_id(self):
        request = packet("Monitor.LAB.Test.", flags=0x0100)
        result = answer(request, *self.config)
        self.assertEqual(result[:12], HEADER.pack(6789, 0x8500, 1, 1, 0, 0))
        self.assertEqual(result[12:read_question(result)[3]], request[12:])
        self.assertEqual(result[-4:], bytes([192, 0, 2, 20]))

    def test_missing_name_and_missing_type_are_different(self):
        for name, expected in (("missing.lab.test", 3), ("router.lab.test", 0), ("ops.lab.test", 0)):
            with self.subTest(name=name):
                ident, flags, qd, count, _, _ = HEADER.unpack_from(self.exchange(name, kind=28))
                self.assertEqual((ident, flags & 15, qd, count), (6789, expected, 1, 0))
                self.assertTrue(flags & 0x0400)

    def test_refuses_other_domains_and_question_classes(self):
        for name, qclass in (("notlab.test", 1), (".", 1), ("monitor.lab.test", 3)):
            flags = HEADER.unpack_from(self.exchange(name, qclass=qclass))[1]
            self.assertEqual(flags & 15, 5)
            self.assertFalse(flags & 0x0400)

    def test_unsupported_opcode(self):
        reply = self.exchange("monitor.lab.test", flags=0x0800)
        self.assertEqual(HEADER.unpack(reply)[1] & 15, 4)

    def test_truncated_question_returns_formerr(self):
        reply = answer(packet("monitor.lab.test")[:-1], *self.config)
        self.assertEqual(HEADER.unpack(reply), (6789, 0x8001, 0, 0, 0, 0))

    def test_ignores_tiny_oversized_and_reply_datagrams(self):
        for request in (b"hello", bytes(513), packet("router.lab.test", flags=0x8000)):
            self.assertIsNone(answer(request, *self.config))

    def test_zone_rejects_non_test_wrong_address_family_and_foreign_record(self):
        original = json.loads(ZONE.read_text())
        for change in (
            {"zone": "example.org"},
            {"records": [{"name": "worker.lab.test", "type": "AAAA", "address": "192.0.2.4"}]},
            {"records": [{"name": "notlab.test", "type": "A", "address": "192.0.2.4"}]},
        ):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "zone.json"
                path.write_text(json.dumps(original | change), encoding="utf-8")
                with self.assertRaises(ValueError):
                    load_zone(path)


class LiveCLITests(unittest.TestCase):
    def test_wire_roundtrip(self):
        cli = [sys.executable, str(HERE / "dns_lab.py")]
        with subprocess.Popen(
            [*cli, "serve", str(ZONE), "--port", "0"], text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as server:
            try:
                lines = queue.Queue()
                reader = threading.Thread(target=lambda: lines.put(server.stdout.readline()), daemon=True)
                reader.start()
                header = lines.get(timeout=3).strip()
                self.assertRegex(header, r"^READY 127\.0\.0\.1:[0-9]+ zone=lab\.test\.$")
                port = header.split()[1].split(":")[1]

                def lookup(name, kind):
                    cmd = [*cli, "query", name, kind, "--port", port]
                    return json.loads(subprocess.check_output(cmd, text=True, timeout=4))

                self.assertEqual(lookup("monitor.lab.test", "AAAA")["answers"],
                                 [{"address": "2001:db8::20", "ttl": 90}])
                self.assertEqual(lookup("monitor.lab.test", "A")["answers"],
                                 [{"address": "192.0.2.20", "ttl": 90}])
                self.assertEqual(lookup("router.lab.test", "AAAA")["status"], "NOERROR")
                self.assertEqual(lookup("missing.lab.test", "A")["status"], "NXDOMAIN")
                self.assertEqual(lookup("example.org", "A")["status"], "REFUSED")
            finally:
                server.terminate()
                server.communicate(timeout=4)

    def test_low_port_rejected_before_bind(self):
        process = subprocess.run([sys.executable, str(HERE / "dns_lab.py"), "serve",
                                  str(ZONE), "--port", "53"], text=True,
                                 capture_output=True, timeout=4, check=False)
        self.assertEqual(process.returncode, 2)
        self.assertIn("listen port", process.stderr)


if __name__ == "__main__":
    unittest.main()
