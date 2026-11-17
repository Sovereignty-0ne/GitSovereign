# Git-Sovereign Software Security Requirements
**Version:** 0.1.0-DRAFT  
**Status:** Draft for owner and independent security review  
**Scope:** Git-Sovereign repository adapter, CI workflows, evidence ledger, policy/configuration, and release artifacts

## 1. Purpose and authority
This document records security requirements for the in-scope development process and software. It is not an authorization grant, certification, or proof of implementation. Genesis supplies immutable task context; GateOne verifies identity and capability; the policy authority issues a scoped decision; Git-Sovereign performs only the authorized repository operation; SCAR records evidence. The model router, model output, CI job, deploy key, and Git-Sovereign adapter are not independent authorization authorities.

## 2. Development-infrastructure requirements
- **DIR-01 — Least privilege:** CI jobs request only the permissions needed by each job. Read-only checks use read-only repository permissions.
- **DIR-02 — Protected integration boundary:** changes are developed on a dedicated branch and proposed through a PR. No automation may directly update protected `main`.
- **DIR-03 — Exact-source verification:** CI checks out and records the exact full commit SHA being evaluated.
- **DIR-04 — Dependency control:** workflow dependencies and third-party actions must be inventoried and reviewed before adoption; the current SSDF workflow uses native Git checkout and no external checkout action.
- **DIR-05 — Secret handling:** credentials are supplied only through the platform secret mechanism when required; secrets must not be committed, logged, placed in SCAR, or copied into artifacts.
- **DIR-06 — Evidence integrity:** evidence references include repository-relative path and digest. A digest establishes byte integrity, not authorship, authorization, or truth.
- **DIR-07 — Fail-closed behavior:** missing, malformed, stale, or unverifiable authorization/evidence produces DENY, BLOCKED, or REQUIRE_CONFIRMATION as defined by the calling policy; it must not be converted to success.
- **DIR-08 — Separation of duties:** code authorship, independent review, owner approval, and protected-branch merge are distinct actions.

## 3. Software security requirements
- **SWR-01 — Default deny:** unknown operation, missing authorization receipt, mismatched repository identity, stale policy epoch, or out-of-scope capability is denied.
- **SWR-02 — Narrow operations:** repository operations accept typed, bounded inputs and explicit path/ref scopes. No arbitrary shell execution or unbounded command passthrough.
- **SWR-03 — Protected refs:** push, force-update, delete, merge, and deployment are separate capabilities. Protected-branch mutation requires explicit human authorization.
- **SWR-04 — Provenance:** every mutation records who, what, when, where, why, and how, plus before/after identifiers and result.
- **SWR-05 — Credential exclusion:** tokens, private keys, passwords, and secret values are prohibited from audit/evidence records.
- **SWR-06 — Integrity:** evidence-ledger records use deterministic canonical encoding and a verifiable hash chain; hashes are not represented as signatures.
- **SWR-07 — Input validation:** reject malformed JSON, duplicate/unknown fields where schema requires, path traversal, symlinks where prohibited, invalid refs, and oversized payloads.
- **SWR-08 — Error handling:** failures remain explicit and machine-readable; no catch-and-continue behavior may mask security failures.
- **SWR-09 — Testability:** security-critical behavior has positive, negative, tamper, boundary, and failure-path tests.
- **SWR-10 — Release provenance:** release artifacts identify source commit, artifact digest, dependency inventory, approvals, and release channel.

## 4. Scope and exclusions
This document covers only Git-Sovereign. It does not assert that other repositories, developer endpoints, third-party suppliers, hosted services, or the user's devices meet these requirements. Third-party and ownership claims remain unverified until their own evidence is reviewed.

## 5. Verification record
Required before promotion: independent reviewer identity, UTC timestamp, exact commit, evidence paths and SHA-256 digests, test/review method, findings, and disposition. Current status: **DRAFT / NOT INDEPENDENTLY VERIFIED**. Owner approval: **PENDING**.
