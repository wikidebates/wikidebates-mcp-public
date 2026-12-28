# Administration GitHub via Wikidebates MCP — roadmap (deferred)

## Objective

Reduce recurring manual repository administration and delivery interventions by extending the existing MCP rather than rebuilding a generic GitHub client. The user explicitly deferred implementation; this is a design note only, not a deployment or permission grant.

## Reuse first

- `github-operations.php`: operation catalog, schemas, per-operation scopes, audit and receipts.
- `github-repository.php`: REST transport, scoped installation tokens, permission validation, token revocation, readback; existing workflow dispatch policy.
- `github-minerva-protection.php`: fixed initial ruleset policy, preflight, local lock, single write and readback.
- `config.example.php` and existing PHP 8.4 tests: disabled-by-default activation, configuration and negative-path coverage.

Existing `workflow.dispatch` is implemented but must be independently enabled and appropriately scoped. The fixed Minerva initial-protection primitive is not a general ruleset update operation. Reuse its safety pattern, not its fixed target or initial-only semantics.

## Proposed sequence

1. Inventory the current deployed capabilities, available GitHub App permissions, and already implemented primitives. Validate and activate only the reviewed, allowlisted workflow dispatch operation (including the Farm coordinator on main).
2. Add bounded read/compare/update operations for repository rulesets and branch protection, preserving mandatory checks, strict freshness and no bypass. Support reviewed additions of individual checks and rules, with expected state and readback; reject drift and unsafe changes.
3. Add repository Actions variable operations with strict target allowlists and expected-value comparisons; validate JSON schema and preserve unrelated keys for coordinated delivery component opt-ins. Start with `DEPLOYMENT_COMPONENTS`.
4. Extend the same catalog incrementally for labels, ordinary repository settings, environments, and selected administrative operations where justified. Study GitHub App installation/organization management separately; the API does not expose every UI capability under every token type.
5. Add explicit approval for sensitive permission changes, destructive actions, or any change to security-critical controls. Keep the existing deployment App's identity and runtime permissions separate from administrative credentials.

## Invariants

- No unrestricted REST proxy, arbitrary endpoints, generic administrator token exposure, or credential output.
- No fabricated checks, branch-protection bypass, disabling required protections for delivery, or automatic escalation.
- Per-operation target, scope, token permissions, preconditions, validation and durable audit receipt; fail closed and reconcile ambiguous outcomes before replay.
- Public source and test fixtures contain no private credentials or operational secrets. Use PHP 8.4 and tabs; preserve compatibility with the deployed MCP and MediaWiki 1.43.
- Tests cover authorization, bad input, stale state, ambiguous write, readback mismatch, no bypass and token revocation. Deploy only after explicit later approval and validated CI.

## Acceptance criteria

An authorized operator can inspect and safely adjust the reviewed GitHub administration settings required to unblock future releases without manual UI intervention, while normal source CI, Farm coordinator gates and production updater protections remain intact. Pilot Minerva onboarding is a separate task: wikidebates/MinervaNeue#42. A fast path for demonstrably static changes is a distinct release-policy improvement, not a relaxation of security controls.
