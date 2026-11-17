#!/usr/bin/env python3
"""Fail-closed SSDF watchdog.

The watchdog distinguishes calculated hashes from verified integrity. A hash is
only trusted when compared with an owner-approved baseline whose exact bytes
are pinned outside the repository. The emitted event hash is unkeyed SHA-256;
it is not a signature or durable SCAR ledger.
"""
from __future__ import annotations

import hashlib
import hmac
from collections import Counter
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / ".github" / "ssdf-policy.json"
TASK_RE = re.compile(r"^\s*- task:\s*([A-Z]{2}\.\d+\.\d+)\s*$", re.MULTILINE)
MAPPING_RE = re.compile(
    r"^\s*-\s*\{\s*task:\s*([A-Z]{2}\.\d+\.\d+)\s*,.*?"
    r"\bimplementation_status:\s*([A-Z_]+)\s*[,}]",
    re.MULTILINE,
)
STATUSES = {"PASS", "FAIL", "BLOCKED", "NOT_RUN", "STALE", "UNPROVEN"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _scalar(raw: str | None) -> str | None:
    if raw is None:
        return None
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _field(block: str, name: str) -> str | None:
    match = re.search(rf"(?m)^\s+{re.escape(name)}:\s*(.*?)\s*$", block)
    return _scalar(match.group(1)) if match else None


def _yaml_list(raw: str | None):
    if raw is None:
        return None
    value = raw.strip()
    if value.startswith("[") and value.endswith("]"):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return None
    return None


def parse_tasks(source: str, status_field: str = "status") -> list[dict]:
    """Parse this repository's deliberately restricted task-record YAML form."""
    matches = list(TASK_RE.finditer(source))
    tasks = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(source)
        block = source[match.start():end]
        tasks.append({
            "task": match.group(1),
            "status": _field(block, status_field),
            "evidence": _yaml_list(_field(block, "evidence")),
            "verified_by": _field(block, "verified_by"),
            "verified_at": _field(block, "verified_at"),
        })
    return tasks


def parse_mapping(source: str) -> list[dict]:
    return [
        {"task": match.group(1), "status": match.group(2)}
        for match in MAPPING_RE.finditer(source)
    ]


def _aware_timestamp(value: str | None) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return False
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return False
    return parsed.astimezone(timezone.utc) <= datetime.now(timezone.utc)


def _safe_evidence_path(value: str, root: Path | None = None) -> Path | None:
    root = (root or ROOT).resolve()
    if not isinstance(value, str) or not value or "\\" in value or ":" in value:
        return None
    candidate = Path(value)
    if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
        return None

    current = root
    for part in candidate.parts:
        current = current / part
        if current.is_symlink():
            return None

    resolved = current.resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        return None
    return resolved if resolved.is_file() else None


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _validate_pass_evidence(task: dict, failures: list[str], root: Path | None = None) -> None:
    task_id = task["task"]
    evidence = task.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        failures.append(f"TASK_PASS_EVIDENCE_EMPTY:{task_id}")
    else:
        for item in evidence:
            if not isinstance(item, dict) or set(item) != {"path", "sha256"}:
                failures.append(f"TASK_PASS_EVIDENCE_RECORD_INVALID:{task_id}")
                continue
            path = _safe_evidence_path(item.get("path"), root)
            expected = item.get("sha256")
            if path is None:
                failures.append(f"TASK_PASS_EVIDENCE_PATH_INVALID:{task_id}:{item.get('path')}")
            elif not isinstance(expected, str) or not SHA256_RE.fullmatch(expected):
                failures.append(f"TASK_PASS_EVIDENCE_HASH_INVALID:{task_id}")
            elif not hmac.compare_digest(_sha256_file(path), expected):
                failures.append(f"TASK_PASS_EVIDENCE_HASH_MISMATCH:{task_id}:{item.get('path')}")

    verifier = task.get("verified_by")
    if not isinstance(verifier, str) or not verifier.strip() or verifier.lower() in {"null", "~"}:
        failures.append(f"TASK_PASS_VERIFIER_MISSING:{task_id}")
    timestamp = task.get("verified_at")
    if not _aware_timestamp(timestamp):
        failures.append(f"TASK_PASS_TIMESTAMP_INVALID_OR_UNTRUSTED:{task_id}")


def _records(path: Path, label: str, status_field: str, failures: list[str]) -> dict:
    if not path.is_file():
        failures.append(f"{label}_FILE_MISSING")
        return {}
    source = path.read_text(encoding="utf-8")
    parsed = parse_mapping(source) if label == "MAPPING" else parse_tasks(source, status_field)
    ids = [record["task"] for record in parsed]
    if not parsed:
        failures.append(f"{label}_TASKS_MISSING")
    if len(ids) != len(set(ids)):
        failures.append(f"{label}_TASK_IDS_DUPLICATE")
    return {record["task"]: record for record in parsed}


def _validate_registries(checklist: dict, classification: dict, mapping: dict,
                         expected_count: int, failures: list[str]) -> None:
    sets = (set(checklist), set(classification), set(mapping))
    if not (sets[0] == sets[1] == sets[2]):
        failures.append("TASK_REGISTRY_ID_SET_MISMATCH")
    if len(checklist) != expected_count:
        failures.append(f"TASK_CHECKLIST_COUNT_INVALID:{len(checklist)}_expected_{expected_count}")
    for task_id in sets[0] & sets[1]:
        if checklist[task_id]["status"] != classification[task_id]["status"]:
            failures.append(f"TASK_CLASSIFICATION_STATUS_MISMATCH:{task_id}")
    for task_id, record in mapping.items():
        if record["status"] not in STATUSES:
            failures.append(f"MAPPING_IMPLEMENTATION_STATUS_INVALID:{task_id}:{record['status']}")


def _validate_classification_summary(path: Path, checklist: dict, failures: list[str]) -> None:
    """Reject a stale or hand-edited summary that disagrees with task records."""
    source = path.read_text(encoding="utf-8")
    match = re.search(r"(?ms)^summary:\s*\n(?P<body>(?:^[ \t]+[^\n]*\n?)*)", source)
    if not match:
        failures.append("CLASSIFICATION_SUMMARY_MISSING")
        return
    reported = {}
    for line in match.group("body").splitlines():
        item = re.fullmatch(r"\s+(PASS|FAIL|BLOCKED|NOT_RUN|STALE|UNPROVEN):\s*(\d+)\s*", line)
        if item:
            reported[item.group(1)] = int(item.group(2))
        elif re.fullmatch(r"\s+total:\s*\d+\s*", line):
            reported["total"] = int(line.split(":", 1)[1].strip())
    actual = Counter(record.get("status") for record in checklist.values())
    for status in STATUSES:
        if reported.get(status) != actual.get(status, 0):
            failures.append(f"CLASSIFICATION_SUMMARY_COUNT_MISMATCH:{status}")
    if reported.get("total") != len(checklist):
        failures.append("CLASSIFICATION_SUMMARY_TOTAL_MISMATCH")


def _validate_policy_path(value, root: Path) -> Path | None:
    if not isinstance(value, str) or not value:
        return None
    candidate = Path(value)
    if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
        return None
    current = root
    for part in candidate.parts:
        current = current / part
        if current.is_symlink():
            return None
    resolved = current.resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        return None
    return resolved


def _verify_baseline(path: Path, policy: dict, workflow_hashes: dict,
                     artifact_hashes: dict, failures: list[str], checks: list[dict]) -> str:
    if not path.is_file():
        failures.append("BASELINE_FILE_MISSING")
        return "BLOCKED"

    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        baseline = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        failures.append("BASELINE_JSON_INVALID")
        return "FAIL"

    status = baseline.get("status")
    if status == "CI_OBSERVED_PENDING_OWNER_APPROVAL":
        checks.append({
            "check": "baseline",
            "status": "PENDING_OWNER_APPROVAL",
            "sha256": digest,
        })
        failures.append("BASELINE_PENDING_OWNER_APPROVAL")
        return "BLOCKED"
    if status != "OWNER_APPROVED":
        failures.append("BASELINE_STATUS_INVALID")
        return "FAIL"

    approval = baseline.get("approval")
    required_approval = ("approved_by", "approved_at", "approval_reference")
    if (not isinstance(approval, dict)
            or any(not isinstance(approval.get(key), str) or not approval[key].strip()
                   for key in required_approval)
            or not _aware_timestamp(approval.get("approved_at"))):
        failures.append("BASELINE_APPROVAL_RECORD_INVALID")
        return "FAIL"

    env_name = policy.get("baseline_approval_env")
    pin = os.environ.get(env_name, "") if isinstance(env_name, str) else ""
    if not pin:
        failures.append("BASELINE_EXTERNAL_OWNER_PIN_MISSING")
        return "BLOCKED"
    if not SHA256_RE.fullmatch(pin):
        failures.append("BASELINE_EXTERNAL_OWNER_PIN_INVALID")
        return "FAIL"
    if not hmac.compare_digest(pin, digest):
        failures.append("BASELINE_EXTERNAL_OWNER_PIN_MISMATCH")
        return "FAIL"

    expected_workflows = baseline.get("expected_workflow_sha256")
    expected_artifacts = baseline.get("expected_artifact_sha256")
    if not isinstance(expected_workflows, dict) or set(expected_workflows) != set(workflow_hashes):
        failures.append("BASELINE_WORKFLOW_INVENTORY_MISMATCH")
    if not isinstance(expected_artifacts, dict) or set(expected_artifacts) != set(artifact_hashes):
        failures.append("BASELINE_ARTIFACT_INVENTORY_MISMATCH")

    for category, expected, actual in (
        ("WORKFLOW", expected_workflows, workflow_hashes),
        ("ARTIFACT", expected_artifacts, artifact_hashes),
    ):
        if not isinstance(expected, dict):
            continue
        for name, expected_hash in expected.items():
            if not isinstance(expected_hash, str) or not SHA256_RE.fullmatch(expected_hash):
                failures.append(f"BASELINE_HASH_INVALID:{name}")
            elif name in actual and not hmac.compare_digest(expected_hash, actual[name]):
                failures.append(f"BASELINE_HASH_MISMATCH:{category}:{name}")

    if any(item.startswith("BASELINE_") for item in failures):
        return "FAIL"
    checks.append({"check": "approved_baseline", "status": "PASS", "sha256": digest})
    return "PASS"


def evaluate(root: Path | None = None) -> tuple[dict, int]:
    root = (root or ROOT).resolve()
    failures: list[str] = []
    checks: list[dict] = []
    policy_path = root / ".github" / "ssdf-policy.json"
    if not policy_path.is_file():
        return {"result": "FAIL", "failures": ["POLICY_FILE_MISSING"], "checks": []}, 1
    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"result": "FAIL", "failures": ["POLICY_JSON_INVALID"], "checks": []}, 1

    if not isinstance(policy.get("policy_version"), str) or not policy["policy_version"]:
        failures.append("POLICY_VERSION_INVALID")

    try:
        head = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            text=True, stderr=subprocess.PIPE,
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        head = "unknown"
        failures.append("FULL_COMMIT_SHA_UNAVAILABLE")
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        failures.append("FULL_COMMIT_SHA_INVALID")

    required = policy.get("required_workflows")
    if (not isinstance(required, list) or not required
            or any(not isinstance(item, str) or not item for item in required)
            or len(required) != len(set(required))):
        failures.append("REQUIRED_WORKFLOW_POLICY_INVALID")
        required = []

    workflow_hashes = {}
    workflow_dir = root / ".github" / "workflows"
    if not workflow_dir.is_dir():
        failures.append("WORKFLOW_DIRECTORY_MISSING")
    for relative in required:
        path = _validate_policy_path(relative, root)
        if path is None or not relative.startswith(".github/workflows/"):
            failures.append(f"REQUIRED_WORKFLOW_PATH_INVALID:{relative}")
            continue
        if not path.is_file():
            failures.append(f"REQUIRED_WORKFLOW_MISSING:{relative}")
            continue
        workflow_hashes[relative] = _sha256_file(path)
        checks.append({
            "check": "required_workflow_sha256",
            "status": "CALCULATED_NOT_TRUSTED",
            "path": relative,
            "sha256": workflow_hashes[relative],
        })

    if workflow_dir.is_dir():
        workflow_files = sorted(workflow_dir.glob("*.yml")) + sorted(workflow_dir.glob("*.yaml"))
        for path in workflow_files:
            relative = path.relative_to(root).as_posix()
            content = path.read_text(encoding="utf-8")
            if re.search(r"(?im)^\s*continue-on-error\s*:\s*true\s*(?:#.*)?$", content):
                failures.append(f"CONTINUE_ON_ERROR_BYPASS:{relative}")
            if re.search(r"(?m)\|\|\s*(?:true|:)(?:\s|$)", content):
                failures.append(f"SHELL_SUCCESS_BYPASS:{relative}")
            if re.search(r"(?im)^\s*uses\s*:\s*actions/checkout(?:@|\s|$)", content):
                failures.append(f"EXTERNAL_CHECKOUT_ACTION:{relative}")

    required_artifacts = policy.get("required_policy_artifacts")
    expected_artifacts = [
        policy.get("mapping_path"), policy.get("checklist_path"),
        policy.get("classification_path"), policy.get("baseline_path"),
        policy.get("test_plan_path"),
    ]
    if (not isinstance(required_artifacts, list)
            or any(not isinstance(item, str) or not item for item in required_artifacts)
            or len(required_artifacts) != len(set(required_artifacts))
            or set(required_artifacts) != set(expected_artifacts)):
        failures.append("REQUIRED_POLICY_ARTIFACT_INVENTORY_INVALID")

    configured_paths = {}
    for key in ("mapping_path", "checklist_path", "classification_path", "baseline_path", "test_plan_path"):
        value = policy.get(key)
        path = _validate_policy_path(value, root)
        if path is None:
            failures.append(f"POLICY_PATH_INVALID:{key}")
        configured_paths[key] = path

    artifact_hashes = {}
    for key in ("mapping_path", "checklist_path", "classification_path", "test_plan_path"):
        path = configured_paths[key]
        if path is None or not path.is_file():
            failures.append(f"COMPLIANCE_FILE_MISSING:{key}")
        else:
            relative = path.relative_to(root).as_posix()
            artifact_hashes[relative] = _sha256_file(path)
            checks.append({
                "check": "compliance_artifact_sha256",
                "status": "CALCULATED_NOT_TRUSTED",
                "path": relative,
                "sha256": artifact_hashes[relative],
            })

    if all(configured_paths[key] is not None and configured_paths[key].is_file()
           for key in ("mapping_path", "checklist_path", "classification_path")):
        checklist = _records(configured_paths["checklist_path"], "CHECKLIST", "status", failures)
        classification = _records(configured_paths["classification_path"], "CLASSIFICATION",
                                   "classification", failures)
        mapping = _records(configured_paths["mapping_path"], "MAPPING",
                           "implementation_status", failures)
        expected_count = policy.get("required_task_count")
        if not isinstance(expected_count, int) or isinstance(expected_count, bool) or expected_count <= 0:
            failures.append("REQUIRED_TASK_COUNT_INVALID")
            expected_count = 0
        _validate_registries(checklist, classification, mapping, expected_count, failures)
        _validate_classification_summary(configured_paths["classification_path"], checklist, failures)

        for task_id, task in checklist.items():
            status = task.get("status")
            if status not in STATUSES:
                failures.append(f"TASK_STATUS_INVALID:{task_id}:{status}")
            elif status == "FAIL":
                failures.append(f"TASK_EXPLICIT_FAIL:{task_id}")
            elif status == "PASS":
                _validate_pass_evidence(task, failures, root)
            else:
                failures.append(f"TASK_NOT_PASS:{task_id}:{status}")

    test_plan = configured_paths.get("test_plan_path")
    if test_plan is None or not test_plan.is_file():
        failures.append("COMPLIANCE_FILE_MISSING:test_plan_path")
    else:
        checks.append({
            "check": "required_test_plan",
            "status": "PRESENT_NOT_TRUSTED",
            "path": test_plan.relative_to(root).as_posix(),
        })

    baseline_status = "BLOCKED"
    baseline_path = configured_paths["baseline_path"]
    if baseline_path is not None:
        baseline_status = _verify_baseline(
            baseline_path, policy, workflow_hashes, artifact_hashes, failures, checks
        )

    explicit_fail = any(item.startswith("TASK_EXPLICIT_FAIL:") for item in failures)
    evidence_or_structure_fail = any(item.startswith((
        "POLICY_", "FULL_COMMIT_SHA_", "REQUIRED_WORKFLOW_", "WORKFLOW_DIRECTORY_",
        "CONTINUE_ON_ERROR_BYPASS:", "SHELL_SUCCESS_BYPASS:", "EXTERNAL_CHECKOUT_ACTION:",
        "COMPLIANCE_FILE_MISSING:", "TASK_REGISTRY_", "TASK_CLASSIFICATION_STATUS_MISMATCH:",
        "TASK_CHECKLIST_COUNT_INVALID:", "TASK_STATUS_INVALID:", "TASK_PASS_",
        "MAPPING_", "CLASSIFICATION_", "CHECKLIST_", "REQUIRED_TASK_COUNT_INVALID",
        "BASELINE_JSON_INVALID", "BASELINE_STATUS_INVALID", "BASELINE_APPROVAL_RECORD_INVALID",
        "BASELINE_EXTERNAL_OWNER_PIN_INVALID", "BASELINE_EXTERNAL_OWNER_PIN_MISMATCH",
        "BASELINE_WORKFLOW_INVENTORY_MISMATCH", "BASELINE_ARTIFACT_INVENTORY_MISMATCH",
        "BASELINE_HASH_INVALID:", "BASELINE_HASH_MISMATCH:",
    )) for item in failures)

    if explicit_fail or evidence_or_structure_fail or baseline_status == "FAIL":
        result, exit_code = "FAIL", 1
    elif failures or baseline_status == "BLOCKED":
        result, exit_code = "BLOCKED", 2
    else:
        result, exit_code = "PASS", 0

    event = {
        "schema": "scar-compatible-event/v1",
        "event_type": "SSDF_POLICY_WATCHDOG",
        "policy_version": policy.get("policy_version"),
        "who": os.environ.get("GITHUB_ACTOR", "local-operator"),
        "what": "evaluate_ssdf_enforcement",
        "when": datetime.now(timezone.utc).isoformat(),
        "where": os.environ.get("GITHUB_REPOSITORY", "local") + "@" + head,
        "why": "fail-closed SSDF 1.1 enforcement",
        "how": "scripts/ssdf_watchdog.py",
        "authorization": "read-only CI evaluation; no mutation authority",
        "memory_loaded": False,
        "network_accessed": bool(os.environ.get("GITHUB_ACTIONS")),
        "files_changed": [],
        "result": result,
        "baseline_status": baseline_status,
        "workflow_sha256_calculated": workflow_hashes,
        "compliance_artifact_sha256_calculated": artifact_hashes,
        "checks": checks,
        "failures": failures,
    }
    canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    event["event_hash"] = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return event, exit_code


def main() -> int:
    event, exit_code = evaluate()
    print("SSDF_POLICY_VERSION=" + str(event.get("policy_version", "UNKNOWN")))
    print("SSDF_WATCHDOG_RESULT=" + event["result"])
    print(json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    for failure in event.get("failures", []):
        print("SSDF_FAILURE=" + failure, file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
