# Mastodon text adapter candidate

This is a portable development candidate, not a configured account, live transport authorization or deployment. It adds a second real API adapter to the existing text-only contract. Existing profiles, queue schema, gateway, independent review and worker are unchanged.

- Uses the documented [credential verification](https://docs.joinmastodon.org/methods/accounts/#verify_credentials) and [status creation](https://docs.joinmastodon.org/methods/statuses/#create) endpoints. An independently reviewed local user token must have the minimum appropriate read-account and write-status permissions.
- Original public text posts only. The instance hostname and immutable local account ID form a single queue identity. Account identity is checked before any post request. No media, link-preview control, polls, replies, federation discovery, registration or OAuth enrolment in this change.
- The instance must be selected by the trusted local operator, not by MCP. Review the TLS origin, DNS, egress restrictions and instance policies before using it. User-provided URLs are never accepted as API origins. No redirects, inherited proxies or automatic retries.
- Validate text without provider I/O; reject unsafe inputs and uncertain receipts. A possibly delivered request remains uncertain in the existing ledger until independently reconciled.
- The current adapter protocol does not pass the immutable request ID to publish(). Do not enable automatic retries. A future reviewed protocol can bind the documented Idempotency-Key header to that ID.
- The initial 500-code-point and 2048-byte text cap is deliberately conservative; the instance's actual constraints may differ.

## Synthetic test

    python3 -B test-social-mastodon.py

All provider calls are injected or mocked. This includes the queue's uncertain-delivery and identity isolation tests.

## Integration gates (not implemented)

Before this adapter can be exposed: extend the private configuration through an explicit versioned migration, implement account routing and mixed-account independent review, bind all account settings to approval, and review the worker's per-account and global suspension and cost policies. The existing paid-provider positive reservation requirement must not be bypassed to represent zero-cost providers; implement an explicit reviewed free-provider policy distinct from a zero-budget paid provider. Review credential enrolment and instance eligibility separately, and run offline regression and private staging before a disabled deployment. No approval or publication is authorized by this candidate.
