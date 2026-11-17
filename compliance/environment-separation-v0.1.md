# Git-Sovereign Development Environment Separation
**Version:** 0.1.0-DRAFT  
**Status:** Describes current CI boundary; production environment separation not fully verified

## Declared boundary
- GitHub Actions executes repository CI on hosted runners.
- The SSDF workflow initializes a Git repository, fetches the exact requested full SHA, and checks out detached at that SHA.
- The workflow requests `contents: read` and does not publish artifacts or deploy software.
- CI evaluation is read-only with respect to repository content; it emits logs and check results.
- Agent changes are staged on the PR head branch; protected `main` is the integration target and is not directly pushed by this workflow.

## Known limitations
- `ubuntu-latest` is a mutable hosted runner image.
- This repository does not establish isolation properties of the hosting provider or its control plane.
- Developer endpoint hardening is outside this repository's evidence.
- The repository does not currently provide a separate production deployment environment with independently verified access boundaries.

## Required verification
Review workflow permissions, runner trust, environment secrets, branch protection, integration bypass actors, artifact retention, and separation between CI and production credentials. Record the actual settings and reviewer; do not infer them from workflow YAML.

**Status:** PARTIALLY DOCUMENTED / NOT INDEPENDENTLY VERIFIED.
