# Git-Sovereign SDLC Roles and Responsibilities
**Version:** 0.1.0-DRAFT  
**Status:** Draft; role assignment and access mapping require owner review

| Role | Responsibility | Explicit boundary |
|---|---|---|
| Repository owner | Defines policy, approves baseline, authorizes protected-branch merge and exceptions | Owner approval cannot be inferred from commit activity |
| Task requester | Supplies task intent, target repository, scope, and acceptance criteria | Cannot self-issue an authorization receipt |
| Genesis | Creates immutable task envelope and correlation identifier | Does not grant repository permissions |
| GateOne | Verifies authenticated requester and capability | Does not execute Git operations |
| Policy authority / Judge | Evaluates policy and issues scoped decision | Model output is an untrusted proposal, not authority |
| DevAssist420 / router | Coordinates providers and translates intent to structured requests | Not an authorization authority; cannot override DENY |
| Git-Sovereign adapter | Executes only narrow, pre-authorized Git operations | Cannot widen scope, approve itself, or merge protected changes |
| CI runner | Executes declared checks against exact source SHA | CI success is not owner approval or SSDF certification |
| Independent reviewer | Reviews implementation and evidence; records findings | Must not claim tests/reviews not actually performed |
| SCAR / evidence ledger | Records decision, actor, operation, repository/ref, result, and evidence references | Hash chaining alone is not a signature or external trust anchor |

## Required separation
1. Requester identity, device identity, and request intent are distinct attributes.
2. Authorization decision and repository operation are separate events.
3. Branch update and PR creation are separate from merge approval.
4. Agent branches may receive approved maintenance commits; protected `main` is not a direct-push target.
5. Owner baseline approval and the external protected digest pin are independent controls.

## Review and maintenance
The owner must map these roles to actual GitHub principals, integrations, permissions, and bypass modes. This document does not establish that a named person or integration currently has any specific permission. Review on role, permission, or workflow changes and at least annually.

**Verification:** NOT RUN. **Owner acceptance:** PENDING. **Effective status:** DRAFT ONLY.
