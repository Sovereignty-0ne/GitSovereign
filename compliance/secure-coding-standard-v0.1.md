# Git-Sovereign Secure Coding Standard
**Version:** 0.1.0-DRAFT  
**Status:** Proposed standard; adoption and independent review pending

## Required practices
1. Validate all external inputs against explicit schemas, types, bounds, and allowed values.
2. Default-deny unknown operations, missing authorization receipts, repository mismatches, stale policy epochs, and ambiguous scopes.
3. Keep authentication, authorization, orchestration, and execution separate.
4. Never use untrusted model output as executable instructions or authority.
5. Avoid shell execution for repository operations; where a shell is required in CI, use fixed commands, strict mode, bounded arguments, and no interpolated untrusted input.
6. Reject path traversal and disallowed symlinks; resolve paths beneath a trusted repository root.
7. Do not log tokens, passwords, private keys, or raw secret values.
8. Use cryptographic randomness only for security-sensitive nonce/key generation; do not substitute general-purpose PRNGs.
9. Use standard-library or reviewed cryptographic primitives; do not implement custom cryptographic algorithms.
10. Use deterministic serialization for hashed records and version the schema.
11. Make audit records append-only; corrections are new linked records, not silent rewrites.
12. Handle errors explicitly. Do not suppress failures, convert errors to success, or continue after a security invariant fails.
13. Test positive, negative, malformed, boundary, tampering, concurrency, and failure paths.
14. Review dependencies, licenses, provenance, and update sources before adding them.
15. Require peer review for security-sensitive changes and owner authorization for protected-branch merge.

## Language-specific notes
- JavaScript: use Node built-ins where practical; validate plain JSON values; reject non-finite numbers, circular values, and prototype-bearing objects in canonical evidence payloads.
- Python: use explicit types and bounded parsing; avoid unsafe deserialization and shell invocation; enforce repository-root path containment.
- Shell: use `set -Eeuo pipefail`; quote expansions; check nonzero statuses; do not rely on pipelines that mask failures.

## Enforcement
The standard must be mapped to automated checks and human review records. The presence of this draft does not establish adoption, training, or conformance.

**Adoption authority:** repository owner.  
**Training evidence:** NOT PROVIDED.  
**Independent review:** NOT RUN.
