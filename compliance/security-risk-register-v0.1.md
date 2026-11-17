# Git-Sovereign Security Risk Register
**Version:** 0.1.0-DRAFT  
**Status:** Initial inventory; likelihood/impact ratings require owner and independent reviewer validation

| ID | Threat / weakness | Impact | Existing mitigation | Residual risk / next action |
|---|---|---|---|---|
| R-01 | Unauthorized or over-scoped repository mutation | Protected source or history altered | Default-deny contract; narrow operations; separate mutation capabilities | Verify actual GateOne receipt validation and GitHub branch controls |
| R-02 | Direct update to protected `main` | Unreviewed code enters integration branch | PR workflow and protected-branch ruleset | Independently verify all active protection settings and integration bypass scope |
| R-03 | Credential disclosure in source or logs | Repository/account compromise | Secret scan; no credentials in SCAR | Expand scanner coverage and verify secret scanning platform settings |
| R-04 | Evidence path traversal or symlink substitution | False or external evidence accepted | Watchdog path containment and symlink checks | Add filesystem race/TOCTOU tests and review runner filesystem assumptions |
| R-05 | Evidence digest treated as proof of authorship or truth | False compliance assurance | Policy explicitly distinguishes integrity from trust | Require independent verifier and authenticated signature/attestation where applicable |
| R-06 | Stale or substituted workflow/artifact baseline | Unreviewed control changes | Owner-approved baseline plus external digest pin | Owner must review exact bytes and set protected digest variable |
| R-07 | Missing policy scan directory | False impression of complete RNG scan | Guard reports `RNG_SCAN_SCOPE_ABSENT=backend/policy` | Restore or explicitly define policy source path; do not claim absent scope was scanned |
| R-08 | Incomplete third-party inventory | Vulnerable or improperly licensed component | Ownership manifest marks inventory NOT_AUDITED | Complete dependency/SBOM inventory and source/license review |
| R-09 | Missing vulnerability intake and remediation process | Vulnerabilities remain undiscovered or unresolved | No verified operating process recorded | Owner must approve disclosure channel, response roles, severity and SLAs |
| R-10 | Unpinned CI toolchain / mutable runner image | Non-reproducible or changed build environment | CI records observed runtime versions | Pin supported tool versions and runner image where feasible |

## Trust boundaries
- AI/provider output is untrusted input.
- GitHub authentication proves which credential was used, not that an operation is authorized by application policy.
- ED25519 public-key presence does not prove private-key custody or the intended permission scope.
- Hashes prove byte equality relative to a trusted reference, not signer identity.
- CI logs are platform records; current watchdog event output is not an independently durable SCAR anchor.

## Review record
Threat-model workshop: NOT RUN.  
Reviewer: NOT ASSIGNED.  
Owner acceptance: PENDING.  
Risk acceptance: NONE RECORDED.
