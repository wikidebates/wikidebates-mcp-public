# GitHub administration from ChatGPT — reuse-first roadmap

## Objective

Let the authorized operator carry out the GitHub operations actually needed for Wikidebates development and delivery from ChatGPT, without recurring manual website or server-terminal interventions. The objective is end-to-end availability, not reimplementing GitHub's API. Review and commissioning remain separate from deployment and permission grants.

## Routing: reuse before adding code

1. Use the official GitHub connector for ordinary repository reads and searches, branches, files, commits, issues, issue/PR label assignment and removal, PR metadata, reviews, merges and auto-merge, CI results, logs, artifacts and failed-job or individual-job reruns. Its GET interface also supports release, branch and ruleset inspection where the connection has the required access. Admin-only reads may be unavailable.
2. Use the existing Wikidebates GitHub catalog for repository creation, reviewed merge-method settings, protection inspection and operation receipts. Prefer its scoped tokens and structured validation to general-purpose commands.
3. For an otherwise unsupported task, assess the already existing independently authorized webmaster terminal (`terminal_submit`, `terminal_process`) and GitHub CLI, if provisioned and permitted for that particular operation. This is a separate access path, not permission to circumvent another tool's denial, owner approval, protected branch, deployment policy, or deliberately disabled privileged capability. Do not extract credentials. Verify the exact account/permissions, target and applicable policy; reconcile ambiguous outcomes rather than replaying writes. The terminal's GitHub user credential is a different authority from the scoped MCP App; its availability is not a permanent entitlement or proof of authorization for every endpoint. Do not copy it, broaden its privileges or build an unrestricted proxy around it.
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
| Workflow dispatch | No dedicated write | Existing CLI path validated on an inert isolated workflow; scoped adapter implemented but inactive | Reuse the authorized CLI for ordinary approved CI; commission the restricted adapter only for a proven need |
| Update PR branch | No dedicated native update-branch operation | Existing CLI route validated end to end on a disposable PR | Reuse with expected head SHA, exact head/base checks and readback; no new adapter at present |
| Cancel workflow / rerun entire workflow | No dedicated operation | Existing CLI path validated end to end on the same isolated run; Farm automatic cancellation remains separate | Reuse for verified ordinary CI runs; preserve deployment gates |
| Edit rulesets / branch protection | No dedicated write | Conditional initial Minerva creation, not general update; Minerva already has an active strict ruleset | Do not rerun creation or generalize policy without a proven independently reviewed need; preserve protections |
| Repository Actions variables | No dedicated write | Existing CLI route validated: create, read, update, delete isolated variable | Reuse for approved settings only; preserve unrelated state and separately review delivery-critical variables |
| Ordinary repository settings | No dedicated general write | Merge-method catalog and CLI setting change/restore validated | Reuse, after checking exact target and expected state |
| Delete work branches | No dedicated delete-ref operation | Existing CLI deletion validated on exact disposable branches | Reuse only after checking branch identity, refs and uses; no automatic deletion of protected/shared branches |
| Other repository administration (repository labels, tags, releases, organization/App permissions, environments) | Partial; distinguish reading from writing | Common infrastructure; no end-to-end test of these mutations | Defer until a concrete gap is observed |

## Workflow and delivery boundaries

Existing `workflow.dispatch` checks an approved repository, workflow, blob and exact main head before dispatch. The GitHub dispatch API refers to a branch/tag, so this preflight is not an atomic expected-SHA lease. The current policy explicitly excludes privileged deployment targets. Do not enable the Farm coordinator through this adapter unchanged; keep the existing automatic scheduling and protected workflow. If a manual wakeup is genuinely needed, review the entire trusted workflow and its dependencies, the race, input restrictions, and existing deployment controls before authorizing a distinct policy. Do not require manual repinning at every merge, or weaken the deployment identity/gates. Acceptance of a dispatch is not successful delivery.

Do not confuse `update_ref` or changing PR metadata with native update-branch. The latter is asynchronous; use a verified expected head and inspect the resulting PR rather than force-pushing, merging implicitly or retrying uncertain requests.

## End-to-end verification (2027-01-02)

- Authenticated ChatGPT discovery confirms the specialized repository creation/settings and protection inspection catalog is available; workflow dispatch remains disabled and ungranted, and the Minerva initial-protection operation is disabled. Read-only inspection of the current production repositories found strict required-status-check rulesets, so bringing a PR branch up to date is a real use case. The official connector can read repository ruleset details; some branch-rule endpoints are not exposed by its GET allowlist.
- Native update-branch was executed once via the existing GitHub CLI in the independently authorized non-root terminal, against a draft PR using two temporary branches in the existing isolated test repository. The exact head SHA was supplied. The head changed from one commit behind the base to zero; only its own intended diff remained, the PR was not merged, and the default branch was unchanged. The PR was closed and both temporary branches deleted after their exact refs were observed. No workflows ran in the test repository.
- A uniquely named inert repository Actions variable was created, read back, changed, read back, deleted and checked absent. One ordinary repository setting was changed and restored, with readback both times. These were isolated tests, not changes to production configuration. The authenticated terminal can also read repository Actions variable metadata and workflow state; this does not authorize editing deployment settings.
- These results establish that the main missing ordinary GitHub operations can already be completed from a conversation. Do not make a new adapter, Auth0 change, App permission change or production release merely to duplicate them. Ruleset writes and other untested administrative operations remain conditional follow-up only; use the exact operation's applicable independent approval if required.
- The installed public source revision and validated private assembly can have different Git identities by design (existing public-only release procedure). Do not treat different identifiers alone as a deployment fault. An Auth0 probe failure is a separate maintenance problem, not an impediment to the demonstrated terminal route.

## GitHub Actions completion — isolated live acceptance (2027-01-02)

- The already authorized, non-root terminal and GitHub CLI were used for all three missing ordinary Actions write operations. The isolated test repository had no existing workflow, run or open PR. A temporarily registered `workflow_dispatch` fixture had no checkout, external actions, secrets or token permissions, and a bounded two-minute job. The fixture needed to exist on the test repository's default branch for registration; no production repository was changed.
- One dispatch request returned a run ID. An independent GitHub connector read matched the repository, workflow, exact commit and dispatch event. One ordinary cancellation request then reached terminal state `completed/cancelled` on attempt 1.
- One whole-run rerun request (not a failed-job or individual-job rerun) subsequently reached `completed/success` on attempt 2, with the same run ID and source commit. The temporary workflow was deleted; its observed state is `deleted`, and the restored Git tree exactly equals the predecessor tree with zero files changed. The two test commits and the Actions audit history remain.
- The scoped catalog still advertises dispatch as disabled and ungranted. This is not a failure of the tested terminal route, and the fixture does not authorize privileged deployment dispatch. No OAuth scope, GitHub App permission, runner policy or production state was changed. Do not duplicate these three operations in PHP solely for coverage.
- Minerva's current active default-branch ruleset already requires PRs, strict status checks, no deletion/non-fast-forward and has no bypass actors. It is not an empty initial target. Any future adjustment to its exact required checks or delivery integration remains a separate reviewed Minerva onboarding task; do not infer that the old initial-creation policy should replace it.

### Operational routing for ordinary Actions work

1. Read the repo/workflow/run with the official connector where supported. Identify the exact organization repository ID, workflow ID and path, ref, expected commit/blob, event, run ID and attempt. Inspect the workflow and invoked code for unintended privileged, deployment or write effects; don't route a previously refused action through a broader credential.
2. Prefer the official connector for failed-job and individual-job reruns, status, jobs and logs. For a genuinely missing ordinary operation on an authorized target, use the existing terminal with an explicit bounded GitHub CLI request, not a new general-purpose API proxy. Check current state just before acting; a preflight is not an atomic ref or run-attempt lease.
3. For dispatch, make one request for the reviewed ref and capture the returned run ID where supported, then independently verify its identity and head. For cancellation, only target the verified in-flight run; for full rerun, require a completed run and inspect the historical commit and permissions, then observe the incremented attempt. Reconcile acceptance/transport uncertainty by readback before considering another action. Never claim an accepted mutation is completed or equate CI completion with production deployment.
4. If a necessary operation is blocked by actual authorization, quota, plan limits, policy, or a privileged gate, retain that boundary and report the exact blocker. Introduce a narrowly scoped adapter only if there is a concrete benefit such as least privilege or an independent approval path; use the existing catalog, audit and token transport.

## Acceptance and invariants

- Start with read-only checks from a real ChatGPT conversation: official connector capabilities, MCP discovery and actual grant booleans, source/private assembled release identity, and the authorized terminal's suitability. Record what works versus merely exists in source.
- Representative ordinary unsupported operations have been verified on the existing isolated test target; do not repeat synthetic writes on production or deploy merely to prove coverage. Test additional operations only if a real need remains.
- If a specialized adapter is necessary, extend the current catalog/transport/scoped-token/audit/test architecture; ensure operation-specific target restrictions, authorization, preconditions, outcome reconciliation, and negative-path tests. Do not add an unrestricted REST proxy or credential output.
- Never disable required checks, fabricate checks, bypass branch protections, retry ambiguous writes blindly, or use another identity to evade an explicit refusal or independent owner authorization. Preserve separation from the deployment App.
- Public source and fixtures contain no private configuration, credentials or operational secrets. Use PHP 8.4, tabs, MediaWiki 1.43 compatibility, exact reviewed CI and explicit approval before deploying.
- Success: the operator can complete representative ordinary GitHub tasks entirely from ChatGPT, identifies genuine remaining owner-only actions, and needs no repeated website/terminal intervention for tasks already covered. Record real acceptance, not speculative operation coverage. Carry this routing rule into future project conversations; only request owner intervention after the applicable authorized routes are genuinely insufficient.

Minerva onboarding remains a separate task: wikidebates/MinervaNeue#42. A fast path for demonstrably static changes remains a distinct release-policy improvement.
