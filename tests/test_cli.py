"""Run the built CLI against synthetic evidence in isolated workspaces."""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


GRAPH, VERSION = sys.argv[1:3]
del sys.argv[1:3]

CSV_HEADER = b"timestamp,sourceIP,destinationIP,sourcePort,destinationPort,protocol,bytesTransferred\n"
CSV = CSV_HEADER + (
    b"2026-01-01 00:00:00,192.168.1.10,192.168.1.20,51524,22,TCP,40\n"
    b"2026-01-01 00:00:04,192.168.1.10,192.168.1.20,51525,80,TCP,60\n"
    b"2026-01-01 00:00:08,192.168.1.10,192.168.1.20,51526,443,TCP,80\n"
    b"2026-01-01 00:00:09,192.168.1.30,192.168.1.20,51527,53,UDP,20\n"
)
ZEEK = (
    b"#separator \\x09\n"
    b"#fields\tts\tid.orig_h\tid.resp_h\tid.orig_p\tid.resp_p\tproto\torig_bytes\tresp_bytes\tconn_state\n"
    b"1767225600.0\t192.168.1.10\t192.168.1.20\t51524\t53\tudp\t10\t20\tSF\n"
    b"1767225601.0\t192.168.1.10\t192.168.1.20\t51525\t53\tudp\t-\t5\tSF\n"
)


class CommandLine(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.path = Path(workspace.name)
        self.csv = self.path / "traffic sample.csv"
        self.csv.write_bytes(CSV)
        self.zeek = self.path / "conn.log"
        self.zeek.write_bytes(ZEEK)

    def graph(self, *args, timezone="UTC"):
        return subprocess.run(
            [GRAPH, *args], cwd=self.path, env={**os.environ, "TZ": timezone},
            capture_output=True, text=True, errors="replace", timeout=15,
        )

    def assert_status(self, result, code, diagnostic=""):
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        if diagnostic:
            self.assertIn(diagnostic, result.stderr)

    def analyze_args(self, source=None, fmt="csv", threshold="3", window="8", output="report.json"):
        if source is None:
            source = self.csv
        return ("analyze", "--input", str(source), "--format", fmt,
                "--port-threshold", threshold, "--window", window, "--output", output)

    def assert_evidence(self, report, path, expected, records, mtime):
        self.assertEqual(report["evidence"]["total_imported_records"], records)
        self.assertEqual(len(report["evidence"]["sources"]), 1)
        evidence = report["evidence"]["sources"][0]
        self.assertEqual(evidence["filename"], str(path))
        self.assertEqual(evidence["sha256"], hashlib.sha256(expected).hexdigest())
        self.assertEqual(evidence["imported_records"], records)
        self.assertEqual(evidence["integrity_warnings"], [])
        snapshot = evidence["snapshot"]
        self.assertTrue(snapshot["id"])
        self.assertEqual(snapshot["size_bytes"], len(expected))
        for field in ("capture_started_at_utc", "capture_finished_at_utc"):
            self.assertRegex(snapshot[field], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertEqual(path.read_bytes(), expected)
        self.assertEqual(path.stat().st_mtime_ns, mtime)

    def test_help_and_version(self):
        for args in ((), ("--help",), ("analyze", "--help"), ("demo", "--help")):
            with self.subTest(args=args):
                result = self.graph(*args)
                self.assert_status(result, 0)
                self.assertIn("graph analyze --input", result.stdout)
                self.assertIn("--overwrite", result.stdout)
        result = self.graph("--version")
        self.assert_status(result, 0)
        self.assertEqual(result.stdout.strip(), f"graph {VERSION}")

    def test_dns_with_provenance_and_additive_schema(self):
        fixture = Path(__file__).resolve().parent / "fixtures" / "dns" / "synthetic.tsv"
        before = fixture.read_bytes()
        args = ("analyze", "--input", str(fixture), "--format", "zeek-dns", "--dns-window", "60")
        self.assert_status(self.graph(*args, "--output", "dns.json"), 0)
        report = json.loads((self.path / "dns.json").read_bytes())
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["traffic"]["total_records"], 0)
        self.assertEqual(report["port_scan_alerts"], [])
        self.assertEqual(report["data_quality_warnings"], [])
        dns = report["dns"]
        self.assertEqual(dns["source_index"], 0)
        self.assertEqual(dns["settings"]["window_seconds"], 60)
        self.assertEqual(dns["observations"][0]["timestamp"], "1767225600")
        self.assertEqual(dns["observations"][0]["line"], 6)
        self.assert_evidence(report, fixture, before, 111, fixture.stat().st_mtime_ns)
        self.assert_status(self.graph(*args, "--output", "dns.txt"), 0)
        self.assertIn("DNS INVESTIGATION", (self.path / "dns.txt").read_text())
        self.assert_status(self.graph(*args, "--output", "dns.txt", "--port-threshold", "5"), 2)
        self.assert_status(self.graph("analyze", "--input", str(fixture.with_name("malformed.tsv")),
                                     "--format", "zeek-dns", "--output", "bad.json"), 1, "line 7")
        self.assertFalse((self.path / "bad.json").exists())

    def test_csv_json_with_alert_and_unknown_locations(self):
        mtime = self.csv.stat().st_mtime_ns
        self.assert_status(self.graph(*self.analyze_args()), 0)
        report = json.loads((self.path / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["analysis_settings"], {"port_threshold": 3, "window_seconds": 8})
        self.assertEqual(report["traffic"]["total_records"], 4)
        self.assertEqual(report["traffic"]["total_bytes"], 200)
        self.assertEqual(report["traffic"]["protocol_counts"], {"TCP": 3, "UDP": 1})
        self.assertEqual(report["port_scan_alerts"], [{
            "source_ip": "192.168.1.10", "destination_ip": "192.168.1.20",
            "distinct_ports": 3, "first_seen": "2026-01-01 00:00:00",
            "last_seen": "2026-01-01 00:00:08",
            "first_seen_utc": "2026-01-01T00:00:00Z", "last_seen_utc": "2026-01-01T00:00:08Z",
        }])
        self.assertEqual(report["geography"], {
            "status": "unknown", "coordinates_are_synthetic": False,
            "unmapped_records": 4, "traffic_summaries": [],
        })
        self.assertEqual(list(self.path.glob("*.geojson")), [])
        self.assertIn("possible_port_scans", {issue["code"] for issue in report["forensic_limitations"]})
        self.assert_evidence(report, self.csv, CSV, 4, mtime)

    def test_zeek_reports_and_no_alerts(self):
        mtime = self.zeek.stat().st_mtime_ns
        self.assert_status(self.graph(*self.analyze_args(self.zeek, "zeek")), 0)
        report = json.loads((self.path / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["traffic"]["total_records"], 2)
        self.assertEqual(report["traffic"]["total_bytes"], 35)
        self.assertEqual(report["traffic"]["protocol_counts"], {"UDP": 2})
        self.assertEqual(report["port_scan_alerts"], [])
        self.assert_evidence(report, self.zeek, ZEEK, 2, mtime)
        self.assert_status(self.graph(*self.analyze_args(self.zeek, "zeek", output="report.txt")), 0)
        text = (self.path / "report.txt").read_text(encoding="utf-8")
        for fragment in ("Records: 2", "Total bytes: 35", "No alerts detected.",
                         "Locations unknown.", "Snapshot ID:", "Observation window (seconds): 8",
                         hashlib.sha256(ZEEK).hexdigest()):
            self.assertIn(fragment, text)

    def test_shorter_window_changes_detection(self):
        self.assert_status(self.graph(*self.analyze_args(window="7")), 0)
        report = json.loads((self.path / "report.json").read_text(encoding="utf-8"))
        self.assertEqual(report["port_scan_alerts"], [])

    def test_report_times_match_across_evidence_formats_and_process_timezones(self):
        self.csv.write_bytes(CSV_HEADER + (
            b"2026-01-01T05:45:01.900000001+05:45,192.168.1.10,192.168.1.20,1234,443,TCP,1\n"
            b"2025-12-31T19:00:00.900000001-05:00,192.168.1.10,192.168.1.20,1234,80,TCP,1\n"
        ))
        self.zeek.write_bytes(ZEEK.split(b"1767225600", 1)[0] + (
            b"1767225601.900000001\t192.168.1.10\t192.168.1.20\t1234\t443\ttcp\t1\t0\tSF\n"
            b"1767225600.900000001\t192.168.1.10\t192.168.1.20\t1234\t80\ttcp\t1\t0\tSF\n"
        ))
        for index, timezone in enumerate(("PST8PDT,M3.2.0,M11.1.0", "JST-9")):
            for fmt, path, original in (
                ("csv", self.csv, "2025-12-31T19:00:00.900000001-05:00"),
                ("zeek", self.zeek, "1767225600.900000001"),
            ):
                name = f"{fmt}-{index}.json"
                result = self.graph(*self.analyze_args(path, fmt, threshold="2", window="1",
                                                       output=name), timezone=timezone)
                self.assert_status(result, 0)
                report = json.loads((self.path / name).read_bytes())
                self.assertEqual(report["timestamp_policy"], {
                    "detection_timezone": "UTC", "csv_naive_timezone": "UTC",
                    "fractional_precision_digits": 9, "zeek_time_basis": "unix_epoch_seconds",
                })
                self.assertEqual(len(report["port_scan_alerts"]), 1)
                alert = report["port_scan_alerts"][0]
                self.assertEqual(alert["first_seen"], original)
                self.assertEqual(alert["first_seen_utc"], "2026-01-01T00:00:00.900000001Z")
                self.assertEqual(alert["last_seen_utc"], "2026-01-01T00:00:01.900000001Z")

        self.assert_status(self.graph(*self.analyze_args(self.zeek, "zeek", threshold="2",
                                                        window="1", output="times.txt")), 0)
        text = (self.path / "times.txt").read_text()
        self.assertIn("First seen (UTC): 2026-01-01T00:00:00.900000001Z", text)
        self.assertIn("Original first seen: 1767225600.900000001", text)

    def test_invalid_timestamps_fail_with_reader_line_context(self):
        self.csv.write_bytes(CSV.replace(b"2026-01-01 00:00:00", b"2026-02-29 00:00:00", 1))
        self.zeek.write_bytes(ZEEK.replace(b"1767225600.0", b"1.1234567890", 1))
        for fmt, path, context in (
            ("csv", self.csv, "CSV error at line 2"),
            ("zeek", self.zeek, "Zeek parse error at line 3"),
        ):
            with self.subTest(format=fmt):
                self.assert_status(self.graph(*self.analyze_args(path, fmt)), 1, context)
                self.assertFalse((self.path / "report.json").exists())

    def test_usage_errors(self):
        valid = self.analyze_args()
        cases = [
            (("scan",), "Unknown command"),
            (("analyze",), "Missing required option"),
            (("analyze", "--input", "--format", "csv"), "Missing value"),
            (valid[:-2] + ("--output",), "Missing value"),
            (valid + ("--format", "csv"), "Duplicate option"),
            (valid + ("--overwrite", "--overwrite"), "Duplicate option"),
            (valid + ("--bogus",), "Unknown option"),
            (("--version", "extra"), "Unexpected arguments"),
            (self.analyze_args(fmt="pcap"), "Unsupported input format"),
            (self.analyze_args(output="report.csv"), "--output must end"),
        ]
        for option, values in (("--port-threshold", ("0", "-1", "65537", "1.5", "+1")),
                               ("--window", ("0", "1x", "2147483648", "-8", "999999999999999"))):
            for value in values:
                arguments = list(valid)
                arguments[arguments.index(option) + 1] = value
                cases.append((tuple(arguments), option))
        for args, diagnostic in cases:
            with self.subTest(args=args):
                self.assert_status(self.graph(*args), 2, diagnostic)
        self.assertFalse((self.path / "report.json").exists())

    def test_runtime_errors(self):
        self.assert_status(self.graph(*self.analyze_args("missing.csv")), 1, "Cannot open evidence")
        self.assert_status(
            self.graph(*self.analyze_args(output="missing-dir/report.json")), 1, "Cannot stage output"
        )
        self.csv.write_bytes(b"bad header\n")
        self.assert_status(self.graph(*self.analyze_args()), 1, "Invalid CSV header")
        self.assertFalse((self.path / "report.json").exists())

    def test_overwrite_and_failed_export(self):
        output = self.path / "report.json"
        output.write_bytes(b"existing data")
        args = self.analyze_args()
        self.assert_status(self.graph(*args), 1, "Use --overwrite")
        self.assertEqual(output.read_bytes(), b"existing data")
        self.assert_status(self.graph(*args, "--overwrite"), 0)
        previous = output.read_bytes()
        self.assertEqual(json.loads(previous)["traffic"]["total_records"], 4)

        # Invalid UTF-8 reaches the JSON writer and exercises staging cleanup after failure.
        self.csv.write_bytes(CSV.replace(b"192.168.1.10", b"\xff", 1))
        self.assert_status(self.graph(*args, "--overwrite"), 1, "Cannot encode")
        self.assertEqual(output.read_bytes(), previous)
        self.assertEqual(list(self.path.glob(".graph-output-*")), [])

    def test_output_aliases(self):
        alias = self.path / "alias.txt"
        os.link(self.csv, alias)
        self.assert_status(self.graph(*self.analyze_args(output=alias.name), "--overwrite"),
                           1, "Output refers to an evidence file")
        self.assertEqual(self.csv.read_bytes(), CSV)
        self.assertEqual(alias.read_bytes(), CSV)

        target = self.path / "uncreated.txt"
        symlink = self.path / "symlink.txt"
        symlink.symlink_to(target)
        self.assert_status(self.graph(*self.analyze_args(output=symlink.name)), 1, "already exists")
        self.assert_status(self.graph(*self.analyze_args(output=symlink.name), "--overwrite"),
                           1, "regular file")
        self.assertTrue(symlink.is_symlink())
        self.assertFalse(target.exists())

    def test_concurrent_output_creation(self):
        args = self.analyze_args()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: self.graph(*args), range(2)))
        self.assertEqual(sorted(result.returncode for result in results), [0, 1])
        self.assertIn("already exists", next(result.stderr for result in results if result.returncode != 0))
        self.assertEqual(json.loads((self.path / "report.json").read_bytes())["traffic"]["total_bytes"], 200)

    def test_demo_still_exports_reports_and_synthetic_gis(self):
        data = self.path / "data"
        data.mkdir()
        (data / "network_traffic.csv").write_bytes(CSV)
        (data / "sample_conn.log").write_bytes(ZEEK)
        output = self.path / "demo results"
        output.mkdir()
        args = ("demo", "--output-dir", output.name)
        self.assert_status(self.graph(*args), 0)
        report = json.loads((output / "investigation_report.json").read_bytes())
        self.assertEqual(report["traffic"]["total_records"], 6)
        self.assertTrue(report["geography"]["coordinates_are_synthetic"])
        self.assertTrue((output / "investigation_report.txt").is_file())
        for name in ("locations", "aggregated", "communications"):
            geo = json.loads((output / f"network_{name}.geojson").read_bytes())
            self.assertEqual(geo["type"], "FeatureCollection")
            self.assertTrue(geo["features"])
        self.assert_status(self.graph(*args), 1, "Use --overwrite")
        self.assert_status(self.graph(*args, "--overwrite"), 0)


if __name__ == "__main__":
    unittest.main()
