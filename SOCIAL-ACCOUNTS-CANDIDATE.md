# Multi-account publication: offline registry candidate

This component describes account bindings in memory only. It is not a
runtime profile loader, scheduler, approval mechanism or access grant.
No code path in the existing worker, gateway or owner portal imports it.
The existing v1/v2 profile, queue schema 3 and receipts stay untouched.

## Contract

A version 3 planning profile has the same owner digest, a mandatory
`enabled: false`, a list of up to 64 fictional or independently reviewed
account bindings, explicit platform suspensions, and an optional digest
of the exact legacy profile. Every account has a platform, local alias,
immutable provider identity, language, account suspension, cost mode,
integer cap and reservation, plus optional X image policy. The existing
alias and identity pair is preserved; an alias is scoped to its platform
and cannot be duplicated, nor can the same provider identity be registered
twice on that platform. Mastodon IDs include the instance; this syntax
check is not DNS or egress authorization. Other candidate identities
require adapter-specific validation before integration. No secrets, token
locations, arbitrary API origins or URLs are accepted by the registry.

The modes are paid (positive reserve, including the existing X minimum),
free_candidate (zero, no authority to send), assisted (zero, no API
publication). Zero-budget X remains paid and blocked by existing logic.
The only permitted Substack candidate mode is assisted. No YouTube entry
is available. A registry lookup requires exact owner, platform, alias and
identity; it is not authorization, even when not suspended.

`plan_legacy_profile(config, language="fr")` makes an inert projection
from a validated v1/v2-shaped profile, preserving the existing cap, media
policy, aliases, identity and legacy suspension. The language is supplied
explicitly, not guessed. Keep the original file and ledger; there are no
writes, DB updates, new approvals or provider requests. Never replace
a runtime profile with the planning profile. The current loader refuses
the new version. The test with a synthetic existing receipt confirms that
this projection does not rewrite it or its reservation.

Run `python3 -B test-social-accounts.py` from the source directory.
The new tests use only the standard library and existing queue modules.
They do not access a provider or real configuration.

## Integration roadmap and gates

1. Stabilize the existing owner forms and token enrollment separately,
   retaining exact Origin, CSRF, session, capability and content checks.
   Re-run all legacy suites; perform a real browser synthetic rehearsal
   before any reviewed delivery. Bundle compatible technical activation
   requests where existing authorization covers the exact artifacts;
   no blanket technical or editorial approval.
2. Implement a strict private profile loader and disabled staging;
   verify credential identity per account, segregate tokens and scopes,
   fail closed on unknown provider/capability. Existing profiles remain
   valid; migration is explicitly operator-reviewed, with a durable
   stopped-worker backup, read/verify projection, compare full rows,
   attachments, digests and spending, rollback rehearsal and postcheck.
   Do not roll back a ledger after any provider side effect; retain all
   reservations and ambiguous receipts. This candidate implements only
   the pure projection, not the live migration or rollback.
3. Add immutable publication envelope versioning with operation (original,
   reply, quote, image/carousel or assisted), exact destination, text,
   media hashes/alt/provenance, language, due time and account policy
   revision. Never reinterpret old digests. A stable request ID deduplicates
   replays; add a separate intent collision check scoped by account, action
   and destination. Claim before network; unknown delivery remains blocked
   for that identity. No blind retries.
4. Route through an allowlisted server-side adapter registry. Select
   from exact account/identity, re-evaluate individual and platform
   suspensions, per-account and global ceilings atomically before claim.
   Preserve the old positive reservation rule for paid providers; a distinct
   reviewed free-provider execution policy cannot fall back to paid calls.
   Test concurrent workers, aggregate cap, alias changes, tampered bindings,
   token revocation, expired grants, mid-flight pauses and uncertain receipts.
5. Connect independent browser campaign review across accounts; display
   exact target identity, content, media, destination, local time and UTC,
   per-account costs, totals and expiry. Bind exact sorted IDs and content
   and policy digests. Refuse changed, expired, wrong-owner, suspended,
   cancelled or duplicate selections transactionally. No partial approval
   or implicit publication. Mixed-account approval is not implemented here.
6. Rebase the Mastodon text candidate and review official API/instance
   rules and local identity/egress; synthetic tests first, private
   disabled staging afterward. Bluesky text then images, then only
   permitted interactions. Instagram images/carousels subject to account
   eligibility. LinkedIn eligibility and permission review before coding
   writes. Substack assisted mode if official API writing is unavailable.
   Each network uses the same contract; no generic arbitrary request tool.
7. Add calendar/campaign reads and redacted own receipt metrics. Separate
   temporary external data from authored drafts and minimal operational
   records. Radar imports read-only observations from permitted sources,
   verifies provenance and actual wiki links, creates original individual
   proposals, never autonomously replies. Define retention/deletion and
   AI transfer permissions per source before fetching. YouTube deferred.

All phases require synthetic red/green tests, reviewed public code and
private integration gates before disabled delivery. Provider enrollment
and real publication require their own independent consent. Public
source inventory and workflow changes require the matching reviewed
private verifier changes; do not install this candidate.
