"""Bounded synthetic parser controls, never hardware or performance evidence."""
import copy
import json
import tempfile
import unittest
from pathlib import Path

from verify_evidence import (
    EvidenceError, FIXTURES, REQUIRED_TESTS, decode, parse_test_output,
    percentile99, verify_benchmark,
)

CANDIDATE = "a" * 40
BASELINE = "b" * 40


class EvidenceGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "parser-control.jsonl"
        self.manifest = {
            "fixture_hashes": {name: {"wat_sha256": "1" * 64, "wasm_sha256": "2" * 64} for name in FIXTURES},
            "limits": {"fuel": 100000, "memory_bytes": 1048576, "virtual_fds": 0},
        }
        self.header = {
            "schema": "wsand-bench-v1", "candidate_sha": CANDIDATE, "baseline_sha": BASELINE,
            "cpu_model": "AMD EPYC parser-test-only", "os": "synthetic parser control",
            "rustc": "not a measurement", "target": "x86_64-unknown-linux-gnu", "opt_level": "3",
            "profile": "release", "command": ["fixture", "parser-control"],
            "samples": 100, "warmups": 0, **copy.deepcopy(self.manifest),
        }
        self.rows = [
            {"fixture": name, "index": index, "prepare_ns": 100, "instantiate_ns": 50,
             "entrypoint_ns": 10, "end_to_end_ns": 250, "fuel": 1}
            for name in sorted(FIXTURES) for index in range(100)
        ]

    def verify(self):
        self.path.write_text("\n".join(json.dumps(row) for row in [self.header, *self.rows]) + "\n")
        return verify_benchmark(self.path, CANDIDATE, BASELINE, self.manifest, 200000)

    def test_complete_parser_control_and_nearest_rank(self):
        _, summary = self.verify()
        self.assertEqual(summary["tiny"]["instantiate_ns"], 50)
        self.assertEqual(percentile99(list(range(1, 101))), 99)

    def test_absent_and_stale_evidence_fail(self):
        with self.assertRaises(EvidenceError):
            verify_benchmark(self.path, CANDIDATE, BASELINE, self.manifest)
        self.header["candidate_sha"] = "c" * 40
        with self.assertRaisesRegex(EvidenceError, "candidate_sha"):
            self.verify()

    def test_changed_fixture_policy_and_hardware_fail(self):
        changes = [("fixture_hashes", {}), ("limits", {"fuel": 1, "memory_bytes": 1, "virtual_fds": 0}),
                   ("cpu_model", "Intel Xeon"), ("cpu_model", "not EPYC"), ("profile", "debug"),
                   ("samples", True), ("samples", 0), ("warmups", -1), ("target", ""), ("opt_level", "")]
        original = copy.deepcopy(self.header)
        for key, value in changes:
            with self.subTest(key=key, value=value):
                self.header = {**copy.deepcopy(original), key: value}
                with self.assertRaises(EvidenceError):
                    self.verify()

    def test_missing_duplicated_and_bad_samples_fail(self):
        original = copy.deepcopy(self.rows)
        for changed in [original[:-1], original + [original[0]], [original[1], *original[1:]]]:
            self.rows = changed
            with self.assertRaises(EvidenceError):
                self.verify()
        for key, value in [("index", -1), ("fuel", 0), ("instantiate_ns", 0), ("prepare_ns", True),
                           ("fixture", "unknown"), ("entrypoint_ns", -1)]:
            self.rows = copy.deepcopy(original)
            self.rows[0][key] = value
            with self.subTest(key=key), self.assertRaises(EvidenceError):
                self.verify()

    def test_determinism_and_threshold_are_enforced(self):
        self.rows[0]["fuel"] = 2
        with self.assertRaisesRegex(EvidenceError, "nondeterministic"):
            self.verify()
        self.rows[0]["fuel"] = 1
        for row in self.rows:
            row["instantiate_ns"] = 200000
        with self.assertRaisesRegex(EvidenceError, "threshold"):
            self.verify()

    def test_duplicate_keys_and_nonfinite_values_fail(self):
        for source in ['{"samples":1,"samples":2}', '{"time":NaN}', '{"time":Infinity}', '[]']:
            with self.subTest(source=source), self.assertRaises(EvidenceError):
                decode(source)

    def test_zero_skipped_or_missing_smoke_tests_fail(self):
        names = sorted(REQUIRED_TESTS)
        output = "\n".join(f"test {name} ... ok" for name in names)
        summary = f"\ntest result: ok. {len(names)} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
        self.assertEqual(parse_test_output(output + summary)[1], len(names))
        bad = ["test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out",
               output + summary.replace("0 ignored", "1 ignored"),
               output.replace(names[0], "different_case") + summary,
               output + summary.replace("0 filtered out", "1 filtered out")]
        for text in bad:
            with self.subTest(text=text), self.assertRaises(EvidenceError):
                parse_test_output(text)


if __name__ == "__main__":
    unittest.main()
