# Single-image publication: integration candidate

Status: offline development candidate. No operational configuration, account
enrollment, live provider calls, enablement, or deployment is included.

## Protocol and protections

- The typed gateway stages one bounded, static, non-interlaced RGB/RGBA PNG.
  It accepts 64 KiB chunks with canonical base64, sequential offsets, exact
  size and SHA-256, owner binding, byte-identical replay, quotas and expiry.
  Only image append accepts an extended frame; other operations retain the
  previous frame limit. No arbitrary path, URL, remote fetch or shell.
- Sealing validates PNG structure, CRCs, dimensions and bounded decompression.
  Bytes including provenance chunks are preserved. This narrow validator is
  not a full security audit of image decoding. The staged bytes are adopted
  by the publication ledger atomically with the draft; the separate stage
  is then discarded, leaving a tombstone. Replay cannot create another draft.
- The transactional schema v3 migration retains existing text digests and
  receipts. Image digests bind the exact manifest, upload ID, alternative
  text, AI flag, due time, destination and maximum attempt reservation.
  No image payload is returned by MCP. Storage and history are bounded.
- A single image must pass the independent authenticated browser review;
  the image is embedded only in the authenticated no-store review response,
  with a narrowly scoped data-image CSP. No public image-serving route or
  remote approval operation. Confirmation re-verifies exact bytes and
  current activation, cost review and budget. Local batch approval is refused.
- The worker re-verifies the image and reviewed reservation, atomically claims
  the attempt, verifies account identity, uploads once, sets accessible
  metadata, then posts the exact text with one validated unexpired media ID
  and AI disclosure. Fixed HTTPS paths, no redirects or automatic retries.
  Any ambiguous or pending image result stops the attempt; no text fallback.
  Preserve the reservation and reconcile independently before any new attempt.

## Private deployment prerequisites

The existing version 1 profile remains supported and unchanged. An optionally
reviewed version 2 publication profile adds a private `image` object with
`enabled` (boolean), `reserve_microusd` (integer, conservative floor 210000)
and `cost_reviewed_until` (Unix seconds, no more than 31 days ahead).
This floor is a guard, not a quotation of current provider charges. The
reservation must cover every possible call, including authentication and
identity verification, upload, metadata and post. The owner must independently
verify actual account access, pricing, existing credit, and provider-side cap.
No new credits, auto-recharge, cap increase, or metered call is authorized by
this code. Keep disabled when any prerequisite is unknown. A cost review
extension does not change the immutable reservation; a changed reservation
requires a new draft and review. Discovery flags describe configuration, not
proof that the provider token or actual account is ready.

Media OAuth uses a distinct private `x-oauth-media.local.json` version 2
profile and separate token/lock paths; use only the exact independently
verified media scope (`media` or `media.write`) supported by the actual
provider application. Local owner authorization with the explicit media
option is required. Existing text enrollment is not reused or modified.
Do not place actual profiles, access tokens, account IDs, images or publication
state in the public repository.

Review and pin the protected public source before private assembly. Review
and back up the private ledger and stage, check space and file ownership, test
the schema migration and independent service routing while paused, preserve
existing service identities and OIDC/CSRF controls, and verify request limits
at the real ingress. Restore from the pre-migration backup only if no new
provider attempt has occurred; never downgrade an attempted ledger. Verify
the real deployment and independently authorize a single exact publication
only when actual cost and scope are known. Reconcile uncertain external
results without replay. Retention and deletion of private publication assets
must be handled by the reviewed operator policy.

Official API references (reviewed 2027-01-01; verify again before any live use):

- https://docs.x.com/x-api/media/upload-media
- https://docs.x.com/x-api/posts/create-post
- https://docs.x.com/x-api/media/create-media-metadata
- https://docs.x.com/x-api/getting-started/pricing

Tests use synthetic fixtures and mocked providers; no API spending occurs.
