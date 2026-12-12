#!/usr/bin/env python3
"""Validate the repository's SSDF control inventory and CI guard wiring.

This gate proves repository structure and workflow wiring only. It does not
certify external controls, owner approvals, endpoint posture, or durable SCAR.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path


def _safe_file(root: Path, relative: object) -> Path | None:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        return None
    candidate = Path(relative)
    if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
        return None
    resolved = (root / candidate).resolve()
    try:
        resolved.relative_to(root.resolve())
    except ValueError:
        return None
    return resolved if resolved.is_file() else None


def evaluate(root: Path | str | None = None) -> tuple[dict, int]:
    repo = Path(root).resolve() if root is not None else Path(__file__).resolve().parents[1]
    policy_path = repo / ".github" / "ssdf-policy.json"
    failures: list[str] = []
    checks: list[dict] = []

    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"result": "FAIL", "failures": ["SSDF_POLICY_UNREADABLE"], "checks": []}, 1

    control_artifacts = policy.get("required_control_artifacts", [])
    guard_scripts = policy.get("required_guard_scripts", [])
    guard_workflows = policy.get("guard_workflows", [])

    if not isinstance(control_artifacts, list) or not control_artifacts:
        failures.append("CONTROL_ARTIFACT_INVENTORY_EMPTY")
        control_artifacts = []
    if not isinstance(guard_scripts, list) or not guard_scripts:
        failures.append("GUARD_SCRIPT_INVENTORY_EMPTY")
        guard_scripts = []
    if not isinstance(guard_workflows, list) or not guard_workflows:
        failures.append("GUARD_WORKFLOW_INVENTORY_EMPTY")
        guard_workflows = []

    for relative in control_artifacts:
        path = _safe_file(repo, relative)
        if path is None:
            failures.append(f"CONTROL_ARTIFACT_MISSING_OR_UNSAFE:{relative}")
            continue
        data = path.read_bytes()
        checks.append({
            "check": "control_artifact_present",
            "path": relative,
            "bytes": len(data),
            "status": "PASS",
        })

    scripts: dict[str, Path] = {}
    for relative in guard_scripts:
        path = _safe_file(repo, relative)
        if path is None:
            failures.append(f"GUARD_SCRIPT_MISSING_OR_UNSAFE:{relative}")
        else:
            scripts[relative] = path
            checks.append({"check": "guard_script_present", "path": relative, "status": "PASS"})

    workflows: dict[str, str] = {}
    for relative in guard_workflows:
        path = _safe_file(repo, relative)
        if path is None:
            failures.append(f"GUARD_WORKFLOW_MISSING_OR_UNSAFE:{relative}")
            continue
        content = path.read_text(encoding="utf-8")
        workflows[relative] = content
        if not re.search(r"(?m)^permissions:\s*\n(?:[ \t]+[A-Za-z0-9_-]+:\s*[^\n]+\n?)+", content):
            failures.append(f"WORKFLOW_PERMISSIONS_UNDECLARED:{relative}")
        elif not re.search(r"(?m)^  contents:\s*read\s*$", content):
            failures.append(f"WORKFLOW_CONTENTS_NOT_READ_ONLY:{relative}")
        if re.search(r"(?im)^\s*continue-on-error\s*:\s*true\s*(?:#.*)?$", content):
            failures.append(f"WORKFLOW_CONTINUE_ON_ERROR_BYPASS:{relative}")
        if re.search(r"(?m)\|\|\s*(?:true|:)(?:\s|$)", content):
            failures.append(f"WORKFLOW_SHELL_SUCCESS_BYPASS:{relative}")
        if re.search(r"(?im)^\s*uses\s*:\s*actions/checkout(?:@|\s|$)", content):
            failures.append(f"WORKFLOW_EXTERNAL_CHECKOUT_ACTION:{relative}")
        checks.append({"check": "workflow_read_only_and_no_bypass", "path": relative,
                       "status": "PASS" if not any(x.endswith(":" + relative) for x in failures) else "FAIL"})

    for workflow_path, content in workflows.items():
        for script_path in scripts:
            invocation = re.compile(
                r"(?m)^\s*(?:bash|sh)\s+" + re.escape(script_path) + r"\s*$"
            )
            if not invocation.search(content):
                failures.append(f"GUARD_NOT_WIRED:{workflow_path}:{script_path}")
            else:
                checks.append({"check": "guard_wired", "workflow": workflow_path,
                               "script": script_path, "status": "PASS"})

    result = "FAIL" if failures else "PASS"
    return {
        "schema": "ssdf-control-gate/v1",
        "result": result,
        "scope": "repository artifacts and CI wiring only",
        "checks": checks,
        "failures": failures,
    }, 0 if result == "PASS" else 1


def main() -> int:
    event, code = evaluate()
    print(json.dumps(event, sort_keys=True, separators=(",", ":")))
    for failure in event["failures"]:
        print("SSDF_CONTROL_FAILURE=" + failure, file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
