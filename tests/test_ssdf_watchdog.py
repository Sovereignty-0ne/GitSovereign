import hashlib
import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "ssdf_watchdog.py"
SPEC = importlib.util.spec_from_file_location("ssdf_watchdog", SCRIPT)
WATCHDOG = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WATCHDOG)


class WatchdogParserTests(unittest.TestCase):
    def test_parses_task_records_and_unquotes_scalars(self):
        source = '''tasks:
  - task: PO.1.1
    status: PASS
    evidence: []
    verified_by: "reviewer"
    verified_at: "2026-11-12T19:00:00Z"
'''
        task = WATCHDOG.parse_tasks(source)[0]
        self.assertEqual(task["task"], "PO.1.1")
        self.assertEqual(task["status"], "PASS")
        self.assertEqual(task["evidence"], [])
        self.assertEqual(task["verified_by"], "reviewer")

    def test_parses_classification_field(self):
        source = "tasks:\n  - task: PO.1.1\n    classification: UNPROVEN\n"
        self.assertEqual(WATCHDOG.parse_tasks(source, "classification")[0]["status"], "UNPROVEN")

    def test_parses_inline_mapping_records(self):
        source = "mappings:\n  - {task: PO.1.1, title: \"x\", implementation_status: NOT_RUN, evidence: []}\n"
        self.assertEqual(WATCHDOG.parse_mapping(source), [{"task": "PO.1.1", "status": "NOT_RUN"}])

    def test_rejects_duplicate_and_missing_registries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "tasks.yaml"
            path.write_text("tasks:\n  - task: PO.1.1\n    status: PASS\n  - task: PO.1.1\n    status: PASS\n")
            failures = []
            records = WATCHDOG._records(path, "CHECKLIST", "status", failures)
            self.assertEqual(len(records), 1)
            self.assertIn("CHECKLIST_TASK_IDS_DUPLICATE", failures)


class EvidenceValidationTests(unittest.TestCase):
    def test_evidence_digest_and_path_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "proof.txt").write_text("evidence")
            task = {
                "task": "PO.1.1",
                "evidence": [{"path": "proof.txt", "sha256": hashlib.sha256(b"evidence").hexdigest()}],
                "verified_by": "reviewer",
                "verified_at": "2026-11-12T19:00:00Z",
            }
            failures = []
            WATCHDOG._validate_pass_evidence(task, failures, root)
            self.assertEqual(failures, [])

            task["evidence"][0]["sha256"] = "0" * 64
            failures = []
            WATCHDOG._validate_pass_evidence(task, failures, root)
            self.assertTrue(any("HASH_MISMATCH" in item for item in failures))
            self.assertIsNone(WATCHDOG._safe_evidence_path("../outside", root))
            self.assertIsNone(WATCHDOG._safe_evidence_path("/etc/passwd", root))

    def test_rejects_symlink_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target.txt"
            target.write_text("proof")
            link = root / "link.txt"
            link.symlink_to(target)
            self.assertIsNone(WATCHDOG._safe_evidence_path("link.txt", root))

    def test_requires_timezone_aware_non_future_timestamp(self):
        self.assertTrue(WATCHDOG._aware_timestamp("2026-11-12T19:00:00Z"))
        self.assertFalse(WATCHDOG._aware_timestamp("2026-11-12T19:00:00"))
        self.assertFalse(WATCHDOG._aware_timestamp("2999-01-01T00:00:00Z"))

    def test_rejects_legacy_path_only_evidence(self):
        failures = []
        WATCHDOG._validate_pass_evidence({
            "task": "PO.1.1",
            "evidence": ["README.md"],
            "verified_by": "reviewer",
            "verified_at": "2026-11-12T19:00:00Z",
        }, failures)
        self.assertIn("TASK_PASS_EVIDENCE_RECORD_INVALID:PO.1.1", failures)


class BaselineTests(unittest.TestCase):
    def test_pending_baseline_is_blocked_even_with_matching_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.json"
            path.write_text('{"status":"CI_OBSERVED_PENDING_OWNER_APPROVAL"}')
            pin = hashlib.sha256(path.read_bytes()).hexdigest()
            failures, checks = [], []
            with patch.dict(os.environ, {"SSDF_APPROVED_BASELINE_SHA256": pin}):
                status = WATCHDOG._verify_baseline(
                    path, {"baseline_approval_env": "SSDF_APPROVED_BASELINE_SHA256"},
                    {}, {}, failures, checks,
                )
            self.assertEqual(status, "BLOCKED")
            self.assertIn("BASELINE_PENDING_OWNER_APPROVAL", failures)

    def test_owner_approved_baseline_requires_external_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.json"
            path.write_text(json.dumps({
                "status": "OWNER_APPROVED",
                "approval": {
                    "approved_by": "owner",
                    "approved_at": "2026-11-12T19:00:00Z",
                    "approval_reference": "review-record-1",
                },
                "expected_workflow_sha256": {"workflow.yml": "a" * 64},
                "expected_artifact_sha256": {"artifact.yml": "b" * 64},
            }))
            failures = []
            with patch.dict(os.environ, {}, clear=True):
                status = WATCHDOG._verify_baseline(
                    path, {"baseline_approval_env": "SSDF_APPROVED_BASELINE_SHA256"},
                    {"workflow.yml": "a" * 64}, {"artifact.yml": "b" * 64}, failures, [],
                )
            self.assertEqual(status, "BLOCKED")
            self.assertIn("BASELINE_EXTERNAL_OWNER_PIN_MISSING", failures)

    def test_pin_mismatch_is_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "baseline.json"
            path.write_text(json.dumps({
                "status": "OWNER_APPROVED",
                "approval": {
                    "approved_by": "owner",
                    "approved_at": "2026-11-12T19:00:00Z",
                    "approval_reference": "review-record-1",
                },
            }))
            failures = []
            with patch.dict(os.environ, {"SSDF_APPROVED_BASELINE_SHA256": "0" * 64}):
                status = WATCHDOG._verify_baseline(
                    path, {"baseline_approval_env": "SSDF_APPROVED_BASELINE_SHA256"},
                    {}, {}, failures, [],
                )
            self.assertEqual(status, "FAIL")
            self.assertIn("BASELINE_EXTERNAL_OWNER_PIN_MISMATCH", failures)


class EvaluationTests(unittest.TestCase):
    def _fixture(self, status):
        temp = tempfile.TemporaryDirectory()
        root = Path(temp.name)
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / "compliance").mkdir()
        (root / ".github" / "workflows" / "check.yml").write_text("name: check\n")
        (root / "compliance" / "checklist.yaml").write_text(
            f"tasks:\n  - task: PO.1.1\n    status: {status}\n"
            "    evidence: []\n    verified_by: null\n    verified_at: null\n"
        )
        counts = {name: int(status == name) for name in WATCHDOG.STATUSES}
        summary = "\nsummary:\n" + "".join(
            f"  {name}: {counts[name]}\n" for name in ("PASS", "FAIL", "BLOCKED", "NOT_RUN", "STALE", "UNPROVEN")
        ) + "  total: 1\n"
        (root / "compliance" / "classification.yaml").write_text(
            f"tasks:\n  - task: PO.1.1\n    classification: {status}\n" + summary
        )
        (root / "compliance" / "mapping.yaml").write_text(
            "mappings:\n  - {task: PO.1.1, implementation_status: NOT_RUN}\n"
        )
        (root / "compliance" / "baseline.json").write_text(
            '{"status":"CI_OBSERVED_PENDING_OWNER_APPROVAL"}'
        )
        (root / "compliance" / "test-plan.md").write_text("# fixture test plan\\n")
        policy = {
            "policy_version": "0.2.0-DRAFT",
            "required_task_count": 1,
            "required_workflows": [".github/workflows/check.yml"],
            "checklist_path": "compliance/checklist.yaml",
            "classification_path": "compliance/classification.yaml",
            "mapping_path": "compliance/mapping.yaml",
            "baseline_path": "compliance/baseline.json",
            "test_plan_path": "compliance/test-plan.md",
            "required_policy_artifacts": [
                "compliance/mapping.yaml", "compliance/checklist.yaml",
                "compliance/classification.yaml", "compliance/baseline.json",
                "compliance/test-plan.md",
            ],
            "baseline_approval_env": "SSDF_APPROVED_BASELINE_SHA256",
        }
        (root / ".github" / "ssdf-policy.json").write_text(json.dumps(policy))
        subprocess.run(["git", "init", "-q", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "-c", "user.name=Test",
                        "-c", "user.email=test@example.invalid", "add", "."], check=True)
        subprocess.run(["git", "-C", str(root), "-c", "user.name=Test",
                        "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture"], check=True)
        return temp, root

    def test_explicit_task_fail_is_fail_exit_one(self):
        temp, root = self._fixture("FAIL")
        try:
            event, code = WATCHDOG.evaluate(root)
            self.assertEqual((event["result"], code), ("FAIL", 1))
            self.assertIn("TASK_EXPLICIT_FAIL:PO.1.1", event["failures"])
        finally:
            temp.cleanup()

    def test_unproven_is_blocked_exit_two(self):
        temp, root = self._fixture("UNPROVEN")
        try:
            event, code = WATCHDOG.evaluate(root)
            self.assertEqual((event["result"], code), ("BLOCKED", 2))
        finally:
            temp.cleanup()

    def test_test_plan_is_in_artifact_hash_inventory(self):
        temp, root = self._fixture("UNPROVEN")
        try:
            event, code = WATCHDOG.evaluate(root)
            plan = root / "compliance" / "test-plan.md"
            expected = hashlib.sha256(plan.read_bytes()).hexdigest()
            self.assertEqual(event["compliance_artifact_sha256_calculated"]["compliance/test-plan.md"], expected)
            self.assertTrue(any(
                item.get("check") == "compliance_artifact_sha256"
                and item.get("path") == "compliance/test-plan.md"
                for item in event["checks"]
            ))
        finally:
            temp.cleanup()

    def test_mismatched_task_registries_fail(self):
        temp, root = self._fixture("UNPROVEN")
        try:
            classification = root / "compliance" / "classification.yaml"
            classification.write_text("tasks:\n  - task: PO.9.9\n    classification: UNPROVEN\n")
            event, code = WATCHDOG.evaluate(root)
            self.assertEqual((event["result"], code), ("FAIL", 1))
            self.assertIn("TASK_REGISTRY_ID_SET_MISMATCH", event["failures"])
        finally:
            temp.cleanup()




class RepositoryAuditTests(unittest.TestCase):
    def test_live_42_task_registries_and_summary_are_consistent(self):
        root = SCRIPT.resolve().parents[1]
        failures = []
        checklist = WATCHDOG._records(
            root / ".github/workflows/ssdf/ssdf-42-task-checklist-v0.1.yaml", "CHECKLIST", "status", failures
        )
        classification = WATCHDOG._records(
            root / ".github/workflows/ssdf/ssdf-task-classification-v0.1.yaml", "CLASSIFICATION", "classification", failures
        )
        mapping = WATCHDOG._records(
            root / ".github/workflows/ssdf/ssdf-80053-mapping-v0.1.yaml", "MAPPING", "implementation_status", failures
        )
        self.assertEqual(len(checklist), 42)
        self.assertEqual(set(checklist), set(classification))
        self.assertEqual(set(checklist), set(mapping))
        self.assertTrue(all(checklist[key]["status"] == classification[key]["status"] for key in checklist))
        WATCHDOG._validate_classification_summary(
            root / ".github/workflows/ssdf/ssdf-task-classification-v0.1.yaml", checklist, failures
        )
        self.assertEqual(failures, [])

    def test_classification_summary_drift_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "classification.yaml"
            path.write_text("summary:\n  PASS: 1\n  FAIL: 0\n  BLOCKED: 0\n  NOT_RUN: 0\n  STALE: 0\n  UNPROVEN: 0\n  total: 1\n")
            failures = []
            WATCHDOG._validate_classification_summary(
                path, {"PO.1.1": {"status": "UNPROVEN"}}, failures
            )
            self.assertIn("CLASSIFICATION_SUMMARY_COUNT_MISMATCH:PASS", failures)
            self.assertIn("CLASSIFICATION_SUMMARY_COUNT_MISMATCH:UNPROVEN", failures)

    def test_policy_path_rejects_symlink_components(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "real"
            target.mkdir()
            (target / "policy.json").write_text("{}")
            (root / "alias").symlink_to(target, target_is_directory=True)
            self.assertIsNone(WATCHDOG._validate_policy_path("alias/policy.json", root))

    def test_malformed_workflow_inventory_fails_closed_without_exception(self):
        temp, root = EvaluationTests()._fixture("UNPROVEN")
        try:
            policy_path = root / ".github" / "ssdf-policy.json"
            policy = json.loads(policy_path.read_text())
            policy["required_workflows"] = [{}]
            policy_path.write_text(json.dumps(policy))
            event, code = WATCHDOG.evaluate(root)
            self.assertEqual((event["result"], code), ("FAIL", 1))
            self.assertIn("REQUIRED_WORKFLOW_POLICY_INVALID", event["failures"])
        finally:
            temp.cleanup()


if __name__ == "__main__":
    unittest.main(verbosity=2)
