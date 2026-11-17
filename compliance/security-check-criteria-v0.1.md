# Git-Sovereign Software Security Check Criteria
**Version:** 0.1.0-DRAFT  
**Status:** Draft; criteria require independent review and owner acceptance

## Mandatory checks
| ID | Criterion | Evidence expected | Failure disposition |
|---|---|---|---|
| SC-01 | Exact full commit SHA is checked out | CI log records requested and actual SHA | FAIL |
| SC-02 | Workflow permissions are least-privilege | Workflow permission review | FAIL |
| SC-03 | No hardcoded credentials in tracked source/config | Secret guard output and exact commit | FAIL |
| SC-04 | No prohibited non-cryptographic RNG in policy/evidence scope | RNG guard output plus declared scan scope | FAIL or BLOCKED if scope absent |
| SC-05 | Watchdog parses task registries consistently | Unit tests for IDs, counts, and summary | FAIL |
| SC-06 | PASS evidence is repository-contained and digest-verified | Evidence path, SHA-256, verifier, timestamp | FAIL |
| SC-07 | Symlinks and path traversal are rejected where evidence is read | Negative tests | FAIL |
| SC-08 | Baseline is owner-approved and externally pinned | Approval record and protected Actions variable digest | BLOCKED until supplied; FAIL on mismatch |
| SC-09 | Explicit task failures remain failures | Negative test proves exit 1 | FAIL |
| SC-10 | Incomplete task evidence remains BLOCKED | Negative test proves exit 2 | BLOCKED |
| SC-11 | Evidence ledger detects record tampering and chain breaks | Node test output | FAIL |
| SC-12 | Protected branch changes flow through PR and human merge authorization | Ruleset/branch protection review and PR record | BLOCKED if not verified |

## Review rules
- A passing unit test proves only the behavior exercised by that test.
- A file's presence is not proof that a process is implemented or operating.
- A calculated digest is not a trust anchor unless compared to an independently approved value.
- An empty scan scope is not a passing scan; record the absent scope and limit the conclusion.
- A CI green result does not establish all 42 SSDF practices.
- Reviewer identity and timestamp must identify the actual review event; do not backdate or self-attribute.

## Current execution snapshot
The latest recorded run on PR head `cc18b7e4b53bce743dd9703927ad9e3074b1d68f` reports:
- Native exact-SHA checkout: PASS
- Watchdog syntax and 18 tests: PASS
- Evidence-ledger syntax and 11 tests: PASS
- Secret guard: PASS for tracked source/configuration scan
- RNG guard: PASS only for existing policy/evidence directories; `backend/policy` is absent
- SSDF task evaluation: BLOCKED
- Owner-approved baseline: BLOCKED; pending approval and external pin

This snapshot is a CI observation, not an independent compliance assessment.
