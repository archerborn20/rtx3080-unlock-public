import hashlib
import json
import tempfile
from pathlib import Path
import unittest

from diagnose_usb import audit, parse_report


def refusal():
    return (b"RTX3080 single-GPU unlock EXPERIMENTAL-3\n"
            b"cold state: chip=0x1 SS0=0x12345678 SS1=0x6 sample=1/3\n"
            b"cold-state refusal: SS0 not in the three exact captured states\n"
            b"FINAL status=0x8000000000000006 stage=cold-state attempted=0 driver_release=0 clean=1\n")


class ReportTests(unittest.TestCase):
    def test_cold_state_refusal_not_transaction(self):
        data = parse_report(refusal())
        self.assertEqual(data["result"], "cold_state_refused")
        self.assertEqual(data["attempted"], 0)
        self.assertEqual(data["ss0_observed"], ["0x12345678"])

    def test_clean_transaction_only_reported(self):
        base = b"RTX3080 experiment\nFINAL status=0 stage=transaction attempted=1 driver_release=1 clean=1\n"
        self.assertEqual(parse_report(base)["result"], "transaction_reported_clean")
        self.assertNotEqual(parse_report(base.replace(b"clean=1", b"clean=0"))["result"],
                            "transaction_reported_clean")

    def test_read_only_diagnostic(self):
        data = b"RTX3080 diagnostic\nDIAGNOSTIC FINAL status=0 attempted=0 driver_release=0 pci_writes=0 mmio_writes=0\n"
        self.assertEqual(parse_report(data)["result"], "diagnostic_only")

    def test_corrupt_truncated_or_ambiguous_report(self):
        for raw in (b"", b"RTX3080 test\0\0", b"RTX3080 test\nFINAL status=0", refusal() + refusal()):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                parse_report(raw)


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        assets = self.root / "RTX3080-UNLOCK/ASSETS"
        assets.mkdir(parents=True)
        entries = []
        for i in range(5):
            name = f"asset{i}.bin"
            data = f"asset{i}".encode()
            (assets / name).write_bytes(data)
            entries.append(dict(Name=name, Bytes=len(data), Sha256=hashlib.sha256(data).hexdigest()))
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps(entries))
        efi = self.root / "EFI/BOOT"
        efi.mkdir(parents=True)
        (efi / "BOOTX64.EFI").write_bytes(b"fixture-not-executable")

    def report(self, name, content):
        path = self.root / "RTX3080-UNLOCK" / name
        path.mkdir()
        (path / "REPORT.TXT").write_bytes(content)

    def test_latest_failure_and_existing_clean_transaction(self):
        self.report("RUN02", b"RTX3080 experiment\nFINAL status=0 stage=transaction attempted=1 driver_release=1 clean=1\n")
        self.report("RUN14", refusal())
        result = audit(self.root, self.manifest)
        self.assertEqual(result["exit_code"], 1)
        self.assertFalse(result["integrity_issues"])
        self.assertEqual(result["latest"]["run"], "RUN14")
        self.assertFalse(result["hardware_validated"])
        self.assertFalse(result["efi"]["authenticity_verified"])
        self.assertFalse(result["source_archive_present"])

    def test_faulty_logs_and_asset(self):
        self.report("RUN09", b"\0" * 100)
        self.report("RUN14", refusal())
        (self.root / "RTX3080-UNLOCK/ASSETS/asset0.bin").write_bytes(b"wrong!")
        result = audit(self.root, self.manifest)
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual(result["reports"][0]["result"], "missing_or_corrupt_report")
        self.assertFalse(result["assets"][0]["ok"])
        self.assertTrue(result["integrity_issues"])

    def test_missing_run_report_and_oversized_report(self):
        (self.root / "RTX3080-UNLOCK/RUN06").mkdir()
        self.report("RUN08", b"x" * (1024 * 1024 + 1))
        result = audit(self.root, self.manifest)
        self.assertEqual(result["exit_code"], 2)
        self.assertTrue(all(r["result"] == "missing_or_corrupt_report" for r in result["reports"]))

    def test_symlink_escape_not_followed(self):
        outside = self.root.parent / (self.root.name + "-outside.txt")
        outside.write_bytes(refusal())
        self.addCleanup(outside.unlink)
        path = self.root / "RTX3080-UNLOCK/RUN07"
        path.mkdir()
        (path / "REPORT.TXT").symlink_to(outside)
        self.assertEqual(audit(self.root, self.manifest)["reports"][0]["result"],
                         "missing_or_corrupt_report")

if __name__ == "__main__":
    unittest.main()
