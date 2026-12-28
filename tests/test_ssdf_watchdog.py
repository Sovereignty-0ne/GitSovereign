import hashlib
import importlib.util
import json
import tempfile
import unittest

from blake3 import blake3
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "ssdf_watchdog.py"
SPEC = importlib.util.spec_from_file_location("ssdf_watchdog", SCRIPT)
WATCHDOG = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WATCHDOG)


class ParseTasksTests(unittest.TestCase):
    def test_parses_all_task_fields(self):
        source = '''tasks:\n  - task: PO.1.1\n    status: PASS\n    evidence: ["README.md"]\n    verified_by: "reviewer"\n    verified_at: "2026-11-12T19:00:00Z"\n'''
        tasks = WATCHDOG.parse_tasks(source)
        self.assertEqual(len(tasks), 1)
        self.assertEqual(tasks[0]["task"], "PO.1.1")
        self.assertEqual(tasks[0]["status"], "PASS")
        self.assertEqual(tasks[0]["evidence"], ["README.md"])
        self.assertEqual(tasks[0]["verified_by"], '"reviewer"')

    def test_checklist_cannot_promote_task_beyond_classification(self):
        tasks = WATCHDOG.parse_tasks("""  - task: PS.3.2
    status: PASS
""")
        classifications = WATCHDOG.parse_classifications("""  - task: PS.3.2
    classification: NOT_RUN
""")
        failures = []
        WATCHDOG.validate_classifications(tasks, classifications, failures)
        self.assertIn("TASK_CLASSIFICATION_MISMATCH:PS.3.2:PASS:NOT_RUN", failures)

    def test_classification_inventory_must_match_checklist(self):
        tasks = WATCHDOG.parse_tasks("""  - task: PS.3.2
    status: NOT_RUN
""")
        failures = []
        WATCHDOG.validate_classifications(tasks, [], failures)
        self.assertIn("TASK_CLASSIFICATION_INVENTORY_MISMATCH", failures)

    def test_duplicate_classification_ids_are_rejected_even_when_values_conflict(self):
        tasks = WATCHDOG.parse_tasks("""  - task: PS.3.2
    status: PASS
""")
        classifications = WATCHDOG.parse_classifications("""  - task: PS.3.2
    classification: PASS
  - task: PS.3.2
    classification: NOT_RUN
""")
        failures = []
        WATCHDOG.validate_classifications(tasks, classifications, failures)
        self.assertIn("TASK_CLASSIFICATION_DUPLICATE_ID", failures)

    def test_duplicate_identical_classifications_are_also_rejected(self):
        tasks = WATCHDOG.parse_tasks("""  - task: PS.3.2
    status: NOT_RUN
""")
        classifications = WATCHDOG.parse_classifications("""  - task: PS.3.2
    classification: NOT_RUN
  - task: PS.3.2
    classification: NOT_RUN
""")
        failures = []
        WATCHDOG.validate_classifications(tasks, classifications, failures)
        self.assertIn("TASK_CLASSIFICATION_DUPLICATE_ID", failures)

    def test_rejects_pass_without_evidence_verifier_and_timestamp(self):
        failures = []
        WATCHDOG._validate_pass_evidence({
            "task": "PO.1.1", "evidence": [], "verified_by": "null", "verified_at": "null"
        }, failures)
        self.assertIn("TASK_PASS_EVIDENCE_EMPTY:PO.1.1", failures)
        self.assertIn("TASK_PASS_VERIFIER_MISSING:PO.1.1", failures)
        self.assertIn("TASK_PASS_TIMESTAMP_MISSING:PO.1.1", failures)

    def test_rejects_path_traversal_and_missing_evidence(self):
        self.assertIsNone(WATCHDOG._safe_evidence_path("../outside.txt"))
        self.assertIsNone(WATCHDOG._safe_evidence_path("missing-evidence.txt"))

    def test_validates_timestamp_format(self):
        failures = []
        WATCHDOG._validate_pass_evidence({
            "task": "PO.1.1", "evidence": ["README.md"],
            "verified_by": '"reviewer"', "verified_at": '"not-a-date"'
        }, failures)
        self.assertIn("TASK_PASS_TIMESTAMP_INVALID:PO.1.1", failures)


class WorkflowBypassTests(unittest.TestCase):
    def test_shell_success_bypasses_are_rejected(self):
        for command in ("pytest || true", "npm test || :", "npm audit || exit 0"):
            with self.subTest(command=command):
                self.assertIn("SHELL_SUCCESS_BYPASS", WATCHDOG.workflow_bypass_findings(command))

    def test_continue_on_error_is_rejected(self):
        self.assertIn(
            "CONTINUE_ON_ERROR_BYPASS",
            WATCHDOG.workflow_bypass_findings("      continue-on-error: true"),
        )

    def test_warning_only_lint_is_rejected(self):
        self.assertIn(
            "LINT_EXIT_ZERO_BYPASS",
            WATCHDOG.workflow_bypass_findings("run: flake8 . --exit-zero"),
        )

    def test_optional_project_build_is_rejected(self):
        self.assertIn(
            "OPTIONAL_PROJECT_CHECK_BYPASS",
            WATCHDOG.workflow_bypass_findings("run: npm run build --if-present"),
        )

    def test_always_cleanup_is_not_a_success_bypass(self):
        self.assertEqual(
            [],
            WATCHDOG.workflow_bypass_findings("if: always()\\nrun: docker compose down"),
        )


class HashBoundaryTests(unittest.TestCase):
    def test_sha256_is_limited_to_exact_yaml_yml_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            workflow = Path(directory) / "ci.yml"
            payload = b"on: push\\n"
            workflow.write_bytes(payload)
            self.assertEqual(
                WATCHDOG._sha256_yaml_file_digest(workflow),
                hashlib.sha256(payload).hexdigest(),
            )
            non_yaml = Path(directory) / "README.md"
            non_yaml.write_bytes(payload)
            with self.assertRaises(ValueError):
                WATCHDOG._sha256_yaml_file_digest(non_yaml)

    def test_non_yaml_evidence_uses_blake3(self):
        with tempfile.TemporaryDirectory() as directory:
            evidence = Path(directory) / "evidence.json"
            payload = b'{"evidence":"value"}'
            evidence.write_bytes(payload)
            self.assertEqual(
                WATCHDOG._blake3_file_digest(evidence),
                blake3(payload).hexdigest(),
            )

    def test_watchdog_event_hash_uses_versioned_blake3_profile(self):
        event = {
            "schema": "scar-compatible-event/v1",
            "hash_algorithm": "BLAKE3",
            "hash_profile": "GITSOVEREIGN-SSDF-WATCHDOG-BLAKE3-256-V1",
        }
        canonical = json.dumps(
            event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        self.assertEqual(
            WATCHDOG._canonical_event_hash(event),
            "blake3:" + blake3(canonical).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()
