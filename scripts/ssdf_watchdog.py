#!/usr/bin/env python3
"""Fail-closed SSDF policy watchdog for Git-Sovereign.

The watchdog evaluates repository structure and task evidence. A task cannot
PASS merely because its status says PASS: it must name existing evidence,
a verifier, and a valid verification timestamp. Output is a SCAR-compatible
JSON event, not a signed or externally anchored SCAR ledger.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from blake3 import blake3

ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / ".github" / "ssdf-policy.json"
TASK_START_RE = re.compile(r"^\s*- task:\s*([A-Z]{2}\.\d+\.\d+)\s*$", re.MULTILINE)
ALLOWED_STATUSES = {"PASS", "FAIL", "BLOCKED", "NOT_RUN", "STALE", "UNPROVEN"}


def _sha256_yaml_file_digest(path: Path) -> str:
    if path.suffix.lower() not in {".yml", ".yaml"}:
        raise ValueError("SHA-256 file checks are restricted to YAML/YML files")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _blake3_file_digest(path: Path) -> str:
    return blake3(path.read_bytes()).hexdigest()


def _canonical_event_hash(event: dict) -> str:
    canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "blake3:" + blake3(canonical.encode("utf-8")).hexdigest()



def workflow_bypass_findings(content: str) -> list[str]:
    """Detect constructs that can turn failed or absent checks into green runs."""
    findings: list[str] = []
    patterns = (
        (r"(?im)^\s*continue-on-error\s*:\s*true\s*(?:#.*)?$", "CONTINUE_ON_ERROR_BYPASS"),
        (r"(?m)\|\|\s*(?:true|:|exit\s+0)(?:\s|$)", "SHELL_SUCCESS_BYPASS"),
        (r"(?im)\bflake8\b[^\n]*\s--exit-zero(?:\s|$)", "LINT_EXIT_ZERO_BYPASS"),
        (r"(?im)\bnpm\s+run\s+(?:build|test|lint)\b[^\n]*\s--if-present(?:\s|$)", "OPTIONAL_PROJECT_CHECK_BYPASS"),
    )
    for pattern, code in patterns:
        if re.search(pattern, content):
            findings.append(code)
    return findings


def _field(block: str, name: str) -> str | None:
    match = re.search(rf"(?m)^\s+{re.escape(name)}:\s*(.*?)\s*$", block)
    return match.group(1).strip() if match else None


def parse_tasks(source: str) -> list[dict]:
    matches = list(TASK_START_RE.finditer(source))
    tasks: list[dict] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(source)
        block = source[match.start():end]
        status_raw = _field(block, "status")
        evidence_raw = _field(block, "evidence")
        verified_by_raw = _field(block, "verified_by")
        verified_at_raw = _field(block, "verified_at")
        try:
            evidence = json.loads(evidence_raw) if evidence_raw is not None else None
        except json.JSONDecodeError:
            evidence = None
        tasks.append({
            "task": match.group(1),
            "status": status_raw,
            "evidence": evidence,
            "verified_by": verified_by_raw,
            "verified_at": verified_at_raw,
        })
    return tasks



def parse_classifications(source: str) -> list[tuple[str, str | None]]:
    """Preserve every classification row so duplicate task IDs remain detectable."""
    matches = list(TASK_START_RE.finditer(source))
    classifications: list[tuple[str, str | None]] = []
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(source)
        block = source[match.start():end]
        classifications.append((match.group(1), _field(block, "classification")))
    return classifications


def validate_classifications(tasks: list[dict], classifications: list[tuple[str, str | None]],
                             failures: list[str]) -> None:
    task_ids = [task["task"] for task in tasks]
    classification_ids = [task_id for task_id, _ in classifications]
    if len(classification_ids) != len(set(classification_ids)):
        failures.append("TASK_CLASSIFICATION_DUPLICATE_ID")
    if set(task_ids) != set(classification_ids):
        failures.append("TASK_CLASSIFICATION_INVENTORY_MISMATCH")

    # Do not collapse duplicate IDs into a dictionary: doing so would allow a
    # later row to overwrite an earlier, potentially conflicting classification.
    classification_rows: dict[str, list[str | None]] = {}
    for task_id, classification in classifications:
        classification_rows.setdefault(task_id, []).append(classification)

    for task in tasks:
        task_id = task["task"]
        rows = classification_rows.get(task_id, [])
        if len(rows) != 1:
            continue
        classification = rows[0]
        if classification not in ALLOWED_STATUSES:
            failures.append(f"TASK_CLASSIFICATION_INVALID:{task_id}:{classification}")
        elif task["status"] != classification:
            failures.append(f"TASK_CLASSIFICATION_MISMATCH:{task_id}:{task['status']}:{classification}")

def _safe_evidence_path(value: str) -> Path | None:
    if not isinstance(value, str) or not value or "\\" in value:
        return None
    candidate = Path(value)
    if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
        return None
    resolved = (ROOT / candidate).resolve()
    try:
        resolved.relative_to(ROOT.resolve())
    except ValueError:
        return None
    return resolved if resolved.is_file() else None


def _validate_pass_evidence(task: dict, failures: list[str]) -> None:
    task_id = task["task"]
    evidence = task["evidence"]
    if not isinstance(evidence, list) or not evidence:
        failures.append(f"TASK_PASS_EVIDENCE_EMPTY:{task_id}")
    else:
        for item in evidence:
            if _safe_evidence_path(item) is None:
                failures.append(f"TASK_PASS_EVIDENCE_INVALID:{task_id}:{item}")
    verifier = task["verified_by"]
    if not verifier or verifier in {"null", "~", "''", '""'}:
        failures.append(f"TASK_PASS_VERIFIER_MISSING:{task_id}")
    timestamp = task["verified_at"]
    if not timestamp or timestamp in {"null", "~", "''", '""'}:
        failures.append(f"TASK_PASS_TIMESTAMP_MISSING:{task_id}")
    else:
        normalized = timestamp.strip('"\'')
        try:
            datetime.fromisoformat(normalized.replace("Z", "+00:00"))
        except ValueError:
            failures.append(f"TASK_PASS_TIMESTAMP_INVALID:{task_id}")


def main() -> int:
    failures: list[str] = []
    checks: list[dict] = []
    if not POLICY_PATH.is_file():
        print("SSDF_POLICY=FAIL missing policy file", file=sys.stderr)
        return 2

    try:
        policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        print(f"SSDF_POLICY=FAIL invalid policy file: {error}", file=sys.stderr)
        return 2

    version = policy.get("policy_version")
    if not isinstance(version, str) or not version:
        failures.append("POLICY_VERSION_MISSING")
    for key in ("forbid_continue_on_error", "forbid_shell_success_bypasses", "forbid_external_checkout_actions"):
        if policy.get(key) is not True:
            failures.append("ZERO_TOLERANCE_POLICY_NOT_ENFORCED:" + key)

    try:
        head = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True, stderr=subprocess.PIPE
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError) as error:
        print(f"SSDF_POLICY=FAIL git revision unavailable: {error}", file=sys.stderr)
        return 2
    if not re.fullmatch(r"[0-9a-f]{40}", head):
        failures.append("FULL_COMMIT_SHA_INVALID")

    workflow_dir = ROOT / ".github" / "workflows"
    workflow_hashes: dict[str, str] = {}
    required_workflows = policy.get("required_workflows", [])
    if not isinstance(required_workflows, list) or not required_workflows:
        failures.append("REQUIRED_WORKFLOW_POLICY_INVALID")
        required_workflows = []
    for relative in required_workflows:
        if not isinstance(relative, str) or not relative.startswith(".github/workflows/") or ".." in Path(relative).parts:
            failures.append(f"REQUIRED_WORKFLOW_PATH_UNSAFE:{relative}")
            continue
        if Path(relative).suffix.lower() not in {".yml", ".yaml"}:
            failures.append(f"WORKFLOW_HASH_SCOPE_VIOLATION:{relative}")
            continue
        path = ROOT / relative
        if not path.is_file():
            failures.append("REQUIRED_WORKFLOW_MISSING:" + relative)
            continue
        digest = _sha256_yaml_file_digest(path)
        workflow_hashes[relative] = digest
        checks.append({"check": "required_workflow_sha256", "status": "PASS", "path": relative, "sha256": digest})

    if workflow_dir.is_dir():
        workflow_files = sorted(workflow_dir.glob("*.yml")) + sorted(workflow_dir.glob("*.yaml"))
        for path in workflow_files:
            rel = path.relative_to(ROOT).as_posix()
            content = path.read_text(encoding="utf-8")
            for finding in workflow_bypass_findings(content):
                failures.append(finding + ":" + rel)
            if re.search(r"(?im)^\s*uses\s*:\s*actions/checkout(?:@|\s|$)", content):
                failures.append("EXTERNAL_CHECKOUT_ACTION:" + rel)
    else:
        failures.append("WORKFLOW_DIRECTORY_MISSING")

    try:
        mapping_path = ROOT / policy["mapping_path"]
        checklist_path = ROOT / policy["checklist_path"]
        classification_path = ROOT / policy["classification_path"]
    except (KeyError, TypeError):
        failures.append("POLICY_COMPLIANCE_PATHS_INVALID")
        mapping_path = ROOT / "__missing_mapping__"
        checklist_path = ROOT / "__missing_checklist__"
        classification_path = ROOT / "__missing_classification__"

    for label, path in (("mapping", mapping_path), ("checklist", checklist_path),
                        ("classification", classification_path)):
        if not path.is_file():
            failures.append(label.upper() + "_FILE_MISSING")
        else:
            checks.append({"check": label + "_present_blake3", "status": "PASS", "blake3": _blake3_file_digest(path)})

    tasks: list[dict] = []
    if checklist_path.is_file():
        tasks = parse_tasks(checklist_path.read_text(encoding="utf-8"))
        if classification_path.is_file():
            classifications = parse_classifications(classification_path.read_text(encoding="utf-8"))
            validate_classifications(tasks, classifications, failures)
        expected = int(policy.get("required_task_count", 42))
        task_ids = [task["task"] for task in tasks]
        if len(task_ids) != expected or len(set(task_ids)) != expected:
            failures.append(f"TASK_CHECKLIST_COUNT_INVALID:{len(task_ids)}_expected_{expected}")
        for task in tasks:
            task_id = task["task"]
            status = task["status"]
            if status not in ALLOWED_STATUSES:
                failures.append(f"TASK_STATUS_INVALID:{task_id}:{status}")
                continue
            if status != "PASS":
                failures.append(f"TASK_NOT_PASS:{task_id}:{status}")
            else:
                _validate_pass_evidence(task, failures)

    structural_failures = [failure for failure in failures if not failure.startswith("TASK_NOT_PASS:")]
    result = "FAIL" if structural_failures else ("BLOCKED" if failures else "PASS")
    event = {
        "schema": "scar-compatible-event/v1",
        "event_type": "SSDF_POLICY_WATCHDOG",
        "policy_version": version,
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
        "workflow_sha256": workflow_hashes,
        "checks": checks,
        "failures": failures,
    }
    event["hash_algorithm"] = "BLAKE3"
    event["hash_profile"] = "GITSOVEREIGN-SSDF-WATCHDOG-BLAKE3-256-V1"
    event["event_hash"] = _canonical_event_hash(event)
    print("SSDF_POLICY_VERSION=" + str(version))
    print("SSDF_WATCHDOG_RESULT=" + result)
    print(json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    for failure in failures:
        print("SSDF_FAILURE=" + failure, file=sys.stderr)
    return 0 if result == "PASS" else (2 if result == "BLOCKED" else 1)


if __name__ == "__main__":
    raise SystemExit(main())
