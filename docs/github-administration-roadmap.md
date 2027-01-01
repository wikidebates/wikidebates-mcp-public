# GitHub administration from ChatGPT — reuse-first roadmap

## Objective

Let the authorized operator carry out the GitHub operations actually needed for Wikidebates development and delivery from ChatGPT, without recurring manual website or server-terminal interventions. The objective is end-to-end availability, not reimplementing GitHub's API. Review and commissioning remain separate from deployment and permission grants.

## Routing: reuse before adding code

1. Use the official GitHub connector for ordinary repository reads and searches, branches, files, commits, issues, issue/PR label assignment and removal, PR metadata, reviews, merges and auto-merge, CI results, logs, artifacts and failed-job or individual-job reruns. Its GET interface also supports release, branch and ruleset inspection where the connection has the required access. Admin-only reads may be unavailable.
2. Use the existing Wikidebates GitHub catalog for repository creation, reviewed merge-method settings, protection inspection and operation receipts. Prefer its scoped tokens and structured validation to general-purpose commands.
3. For an otherwise unsupported task, assess the already existing independently authorized webmaster terminal (`terminal_submit`, `terminal_process`) and GitHub CLI, if provisioned and permitted for that particular operation. This is a separate access path, not permission to circumvent another tool's denial, owner approval, protected branch, deployment policy, or deliberately disabled privileged capability. Do not extract credentials. Verify the exact account/permissions, target and applicable policy; reconcile ambiguous outcomes rather than replaying writes.
4. Add a specialized operation only when a recurring verified gap, reliability, least privilege or an independent approval boundary warrants it. Where an operation is present in source but inactive, diagnose activation before writing another implementation.

## Existing implementation

- `github-operations.php`: operation catalog, schemas, per-operation scopes, audit and receipts.
- `github-repository.php`: REST transport, scoped installation tokens, permission validation, token revocation, readback; existing workflow dispatch policy.
- `github-minerva-protection.php`: fixed initial ruleset policy, preflight, local lock, single write and readback. The target-specific creation primitive is not a general update operation.
- `auth0-management-probe.php` and its tests: read-only configuration diagnostics. Distinguish resource scope definition, delegated client grant, user authorization, signed token scope and client catalog. Do not expand Management API permissions merely for diagnostics.
- `config.example.php` and existing PHP 8.4 tests: disabled-by-default activation, configuration and negative-path coverage.
- Farm's existing deployment coordinator, schedule, queue, gates and separate deployment identity. Do not add a competing queue or coordinator.

## Revised priorities

| Operation | Official GitHub connector | Wikidebates existing work | Action |
| --- | --- | --- | --- |
| Ordinary issues, PRs, code and CI diagnosis | Available | Supplementary tools | Reuse; no duplication |
| Labels on issues/PRs | Available | Not needed | Distinguish assigning labels from creating/deleting repository labels |
| Repository creation and merge-method settings | No dedicated write | Implemented | Reuse current authorization and target validation |
| Branch/ruleset inspection | GET supported; admin access may be missing | Dedicated protection inspection | Reuse |
| Workflow dispatch | No dedicated write | Implemented for explicitly reviewed pinned diagnostic/test targets; inactive until separately enabled and granted | Diagnose activation only if a real approved target is needed |
| Update PR branch | No dedicated native update-branch operation | Infrastructure reusable; no dedicated operation established | Evaluate authorized existing CLI path first; if a narrow operation is needed, require expected head SHA and verify asynchronous outcome |
| Cancel workflow / rerun entire workflow | No dedicated operation | Existing Farm automatic cancellation; no dedicated manual adapter established | Evaluate only for an identified need; preserve deployment gates |
| Edit rulesets / branch protection | No dedicated write | Conditional initial Minerva creation, not general update | Only for a proven need and independently reviewed additive policy; preserve protections |
| Actions variables | No dedicated write | No dedicated adapter established | Only for actual authorized delivery/configuration need; preserve unrelated state, require expected state and review permissions separately |
| Other repository administration | Partial | Common infrastructure | Defer until a concrete gap is observed |

## Workflow and delivery boundaries

Existing `workflow.dispatch` checks an approved repository, workflow, blob and exact main head before dispatch. The GitHub dispatch API refers to a branch/tag, so this preflight is not an atomic expected-SHA lease. The current policy explicitly excludes privileged deployment targets. Do not enable the Farm coordinator through this adapter unchanged; keep the existing automatic scheduling and protected workflow. If a manual wakeup is genuinely needed, review the entire trusted workflow and its dependencies, the race, input restrictions, and existing deployment controls before authorizing a distinct policy. Do not require manual repinning at every merge, or weaken the deployment identity/gates. Acceptance of a dispatch is not successful delivery.

Do not confuse `update_ref` or changing PR metadata with native update-branch. The latter is asynchronous; use a verified expected head and inspect the resulting PR rather than force-pushing, merging implicitly or retrying uncertain requests.

## Acceptance and invariants

- Start with read-only checks from a real ChatGPT conversation: official connector capabilities, MCP discovery and actual grant booleans, source/private assembled release identity, and the authorized terminal's suitability. Record what works versus merely exists in source.
- Validate one ordinary unsupported operation on an explicitly approved non-production target if needed, with before/after observations; no production test writes, manual privileged dispatch or new grants merely to prove coverage.
- If a specialized adapter is necessary, extend the current catalog/transport/scoped-token/audit/test architecture; ensure operation-specific target restrictions, authorization, preconditions, outcome reconciliation, and negative-path tests. Do not add an unrestricted REST proxy or credential output.
- Never disable required checks, fabricate checks, bypass branch protections, retry ambiguous writes blindly, or use another identity to evade an explicit refusal or independent owner authorization. Preserve separation from the deployment App.
- Public source and fixtures contain no private configuration, credentials or operational secrets. Use PHP 8.4, tabs, MediaWiki 1.43 compatibility, exact reviewed CI and explicit approval before deploying.
- Success: the operator can complete representative ordinary GitHub tasks entirely from ChatGPT, identifies genuine remaining owner-only actions, and needs no repeated website/terminal intervention for tasks already covered. Record real acceptance, not speculative operation coverage.

Minerva onboarding remains a separate task: wikidebates/MinervaNeue#42. A fast path for demonstrably static changes remains a distinct release-policy improvement.
