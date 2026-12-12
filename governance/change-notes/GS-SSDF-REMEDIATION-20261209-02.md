# Change Note — SSDF remediation

- **Change ID:** GS-SSDF-REMEDIATION-20261209-02
- **Actor / lane:** Assistant implementation / `agent/ssdf-remediation-clean-20261209`
- **Human authorization:** Explicit “Yes” to full SSDF remediation on a dedicated `AppelJr/GitSovereign` branch only.
- **GitHub account:** AppelJr only.
- **Repository:** `AppelJr/GitSovereign`
- **Base commit:** `8fee5531ac8e92c3228f0a19d2c5cdac60eb5237` (`main`, read-only)
- **Working branch:** `agent/ssdf-remediation-clean-20261209`
- **PR:** To be created after branch validation.
- **Machine Owner cryptographic challenge:** NOT_VERIFIED.

## Authorized scope

Implement repository-side SSDF controls and evidence automation on this branch. Preserve fail-closed behavior. Do not fabricate supplier attestations, endpoint compliance, training completion, independent review, owner baseline approval, release archives, vulnerability-feed operation, or durable SCAR anchoring.

## Phase 1 changes

1. Add the pinned BLAKE3 source initialization and build to SSDF enforcement so evidence-ledger tests execute against the generated upstream module.
2. Wire the repository secret-pattern and policy-RNG guards into CI and SSDF enforcement.
3. Correct the secret scanner's broken multiline grep invocation and make scanner errors fail closed.
4. Add a versioned SSDF operating-controls draft.
5. Add an executable control gate that checks required control artifacts, read-only workflow permissions, and guard invocation wiring.
6. Add regression tests for valid wiring and negative cases.

## Risk / blast radius

- CI will fail on detected credential-shaped content, policy RNG, missing control artifacts, unsafe workflow permissions, or missing guard wiring.
- This is repository-side control implementation only. No runtime service, provider adapter, credentials, GitHub repository settings, branch protection, or deployment target is changed.
- Documentation presence and workflow wiring do not establish organizational compliance.
- All 42 task states remain unchanged unless actual task-specific evidence is independently verified.

## Undo

On this branch only, restore exact prior file blobs from Git history for modified files and remove only files introduced by this change. Preserve this note and Git history. If a target has later edits, stop and reconcile. Never force-push or reset shared history.

## Redo

Reapply the exact reviewed patch from the recorded commits after confirming current base blobs. Re-run all affected workflows and record new commit/run identifiers.

## Validation

- BLAKE3 pin/build: NOT_RUN on this clean branch at note creation.
- Secret/RNG guard execution: NOT_RUN on this clean branch.
- Control gate and regression tests: NOT_RUN on this clean branch.
- SSDF task evaluation: BLOCKED until all required task evidence and approvals are established.
- Main branch writes: NONE.
- Merge and deployment: NOT AUTHORIZED.

## Status

APPROVED — APPLYING, within the explicit branch-only authorization.

## Applied commits and actual validation receipt

- BLAKE3 build prerequisite: `27f2823e063e2bb42845fcf847fcd2e654386bbd`
- Change note: `2c043304742ea18cdebb29d5376cf8dd2a263c2e`
- Operating controls document: `173817362727bfb4eabd9bd8e655cdab5d09f582`
- Control gate: `f135f482e607287ce35cd6f7ee3b2a18f084ddff`
- Control gate regression tests: `f4770c89a134ba7737ded456d298f168bb7273de`
- Secret scanner repair: `ad7036ba96d04b2d2f1a53b9003b0f91538709fa`
- Policy inventory: `97a2b24ea3ec33d5fe8e53cc909c969136bcd6ed`
- CI guard/build wiring: `9f241570d81479013f5aaff2db21ab18e20e68ed`
- SSDF enforcement wiring / PR head: `af80a3b53288369ced418f959446e2e862d6ac78`

### Exact GitHub Actions results at PR head

- CI run [48425267511](https://github.com/AppelJr/GitSovereign/actions/runs/48425267511): **SUCCESS**.
  - Native checkout of exact commit: PASS.
  - Pinned BLAKE3 dependency build and generated module syntax: PASS.
  - Secret scan: `SECRET_SCAN_RESULT=PASS`.
  - Policy RNG scan: PASS.
  - SSDF control inventory and guard wiring: PASS.
  - BLAKE3 evidence-ledger test step: PASS.
- Quart App CI run [48425267478](https://github.com/AppelJr/GitSovereign/actions/runs/48425267478): **SUCCESS**.
- SSDF Enforcement run [48425238113](https://github.com/AppelJr/GitSovereign/actions/runs/48425238113): **FAIL / policy BLOCKED**, not a code/test failure.
  - Exact full-SHA checkout: PASS.
  - Pinned BLAKE3 source and build: PASS.
  - Secret scan and policy RNG scan: PASS.
  - Control inventory/wiring gate: PASS.
  - Watchdog syntax: PASS.
  - Python watchdog suite: 8 passed, 0 failed.
  - BLAKE3 evidence-ledger suite: 12 passed, 0 failed.
  - Final policy evaluation: `SSDF_WATCHDOG_RESULT=BLOCKED` because the 42 implementation tasks remain UNPROVEN, BLOCKED, or NOT_RUN. This is the intended fail-closed result.

### Interpretation

The repository guard wiring is now executed and observed in CI. The prior secret scanner false-success defect and its token-substring false positive were corrected before the final PR-head run. The final run emitted `SECRET_SCAN_RESULT=PASS` without scanner errors.

These results establish only the specific repository controls and tests listed above. They do not establish complete SSDF implementation, external/organizational controls, independent review, endpoint compliance, supplier attestations, owner-approved baseline, or durable SCAR persistence.

- PR #5: https://github.com/AppelJr/GitSovereign/pull/5 — OPEN, DRAFT, NOT MERGED.
- PR #4 was closed as superseded because its base included unrelated synthetic-merge history; it was not merged.
- Main branch writes: NONE.
- Deployment/provider activation: NOT PERFORMED.
- Machine Owner cryptographic challenge: NOT_VERIFIED.

## Status

**PHASE 1 APPLIED — CI VALIDATED; OVERALL SSDF BLOCKED.**

## Additional control artifacts and second validation

Additional artifacts:
- Threat model: `compliance/ssdf-threat-model-gitsovereign-v1.0.md`, commit `10f74dcbe402fa6b44e80d2319d6ceec19230ed9`.
- Vulnerability response policy draft: `compliance/ssdf-vulnerability-response-v1.0-DRAFT.md`, commit `59b035effa15285639d3496bbd8c0355ce9b6baa`.
- Third-party component inventory: `compliance/third-party-component-inventory-v1.0.json`, commit `762afdcf5957cd47e35a13b1fc4bc2c9f8367c83`.
- Policy now requires all four control artifacts in the executable control gate: `5dff87aeeccdcb7be0165ea546397ad5110af963`.

Second validation at PR head `5dff87aeeccdcb7be0165ea546397ad5110af963`:
- CI run [48425569827](https://github.com/AppelJr/GitSovereign/actions/runs/48425569827): SUCCESS.
- Python CI run [48425569846](https://github.com/AppelJr/GitSovereign/actions/runs/48425569846): SUCCESS.
- Quart App CI run [48425569843](https://github.com/AppelJr/GitSovereign/actions/runs/48425569843): SUCCESS.
- SSDF Enforcement PR run [48425569873](https://github.com/AppelJr/GitSovereign/actions/runs/48425569873): final watchdog BLOCKED; all preceding steps PASS.
- SSDF Enforcement push run [48425563265](https://github.com/AppelJr/GitSovereign/actions/runs/48425563265): same result; duplicate event execution, not a separate policy outcome.

The control gate reported all four required control artifacts present, both guard scripts present, both workflows read-only/no-bypass, and all four guard-to-workflow invocations wired. The secret scanner emitted `SECRET_SCAN_RESULT=PASS`; the policy RNG guard passed. Python watchdog regression suite: 8 passed, 0 failed. Evidence-ledger suite: 12 passed, 0 failed.

The threat model, vulnerability-response policy, and component inventory are draft/partial artifacts. They do not prove independent review, active PSIRT operations, supplier license/advisory clearance, SBOM generation, endpoint posture, or production provenance.

## Status

**PHASE 1 REPOSITORY CONTROLS: CI-VERIFIED. OVERALL SSDF: BLOCKED.**
