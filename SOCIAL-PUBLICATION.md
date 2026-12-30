# Social publication — first portable foundation

Development candidate only. The optional draft/read/cancel MCP tools are
implemented but disabled by default; the standalone scheduler is implemented
but not provisioned or running in production. No live OAuth authorization,
private profile or live provider call is enabled by this change. The first adapter supports original text posts to the official
X API, including text containing URLs. Media, threads, replies, DMs and
analytics are intentionally not included.

## Boundaries

- The queue is provider-independent and stores one immutable publication
  per request ID: owner digest, platform, account alias, immutable provider
  identity, text and UTC due time. A future adapter implements the same
  validate/publish contract. The synthetic second-provider test is not a
  real integration.
- The owner-only CLI is a local integration harness. Never expose it via
  generic terminal, a public URL, or user-supplied paths. The optional MCP
  gateway derives the owner from the existing verified identity, never
  from tool arguments. A fixed mode-0600 Unix socket in a mode-0700 directory
  accepts only the expected local worker UID and checks the owner digest.
  The gateway is deliberately incapable of approval, publication, OAuth
  enrollment, token retrieval, shell execution or arbitrary file access.
- Creation is a draft; scheduling cannot publish until separately
  approved. Approval binds the precise content digest, platform, account
  and instant. A changed publication requires a new draft and cancellation
  of the previous draft/approval. Queue IDs are case-sensitive 32-character
  lowercase hexadecimal; an uncertain result is queried by the original ID,
  not recreated under a different one.
- States: draft, approved, cancelled, expired, sending, published, failed,
  uncertain. A late approved message expires after one hour. A committed
  claim precedes external I/O. A crash can leave sending indefinitely,
  meaning delivery is unknown; neither sending nor uncertain is eligible
  for automatic replay. Both receipts block subsequent attempts for the
  same immutable provider identity until independent local reconciliation.
  Reconciliation records confirmed delivery or confirmed absence; it never
  turns the old item back into a draft or releases its reservation.
- X checks the actual authorized user ID before each POST and refuses
  account mismatch. HTTP redirects and automatic retries are disabled.
  The ledger stores only a bounded reason and provider ID, never raw
  provider error bodies or credentials. The initial text validation is
  deliberately conservative, not the full weighted X text algorithm.
- Monthly reservations use integer USD millionths, charged on attempts
  rather than on confirmed success, aggregated by platform and immutable
  provider identity (changing a local alias cannot reset the cap). Failure
  or ambiguity retains the
  reservation. The profile defaults to disabled and zero cap. The example
  reserve of USD 0.21 includes the current published worst-case URL post
  price and user identity check; this is a conservative reference estimate,
  not a current tariff verification or actual provider billing. Update
  it if prices change. Configure a separate provider-side spending
  limit and reconcile actual charges.

## Local synthetic validation

Python 3 standard library only; SQLite is included in typical Python builds.
No additional dependencies. Run from the source directory:

    python3 -B test-social-publication.py
    python3 -B test-social-x-oauth.py
    python3 -B test-social-gateway.py
    python3 -B test-social-worker.py
    python3 -B test-social-review.py

The Python tests use temporary directories, local socket pairs and injected provider responses;
it must not connect to a real account. The existing pinned public workflow
is deliberately unchanged in this stage. Add these Python tests to the reviewed
CI inventory and update private source allowlists before activating an
integration. Existing test.php contains synthetic MCP transport/scope tests.
The standalone worker/harness has no production effect.

## Private local harness (not installation instructions)

A separately provisioned 0700 directory owned by the worker account is
required. Place an owner-only 0600 local profile named social.local.json
there; the exact shape is shown in social.example.json with fictitious
identifiers. The profile must remain outside source control. The database
is created as 0600. A live run additionally requires the owner-only OAuth store. The shape of
x-oauth.local.json is shown in x-oauth.example.json, with fictional values.
Never paste codes, tokens or secrets into tool inputs, chat, shell arguments
or logs. Keep enabled=false and cap=0 until the private integration is reviewed.
Use the explicitly registered callback, initially restricted to an IPv4
loopback HTTP URI. Whether that exact callback is accepted by the provider
for the selected app type must be checked in the developer console.
For a worker on a remote server, arrange an owner-controlled local port
forward or review a dedicated HTTPS callback separately; do not make this
local listener public.

From an authorized private terminal, the operator can run:

    python3 -B social_x_oauth.py --directory PRIVATE_DIRECTORY

The command prints the browser consent URL only to that terminal, uses
PKCE S256 and one-time state, accepts one bounded callback, verifies the
actual handle and numeric account ID, then writes an owner-only token
record. The command returns only the verified username and numeric ID.
Use that numeric ID in the publication profile. The example uses a public
client; if the console requires a confidential client, supply its secret
only in the private profile. Request exactly tweet.read, tweet.write,
users.read and offline.access. Refresh is locked and replaces rotated
tokens atomically; an interrupted or ambiguous rotation leaves a durable
blocked marker and requires explicit re-enrollment of the same identity.
No background refresh occurs merely by opening the queue, reading status,
or enrolling; the worker requests a usable token only after an approved
publication has been claimed. The initial local harness has not performed
any live exchange. The actual configured account name is private
installation data, not a public fixture.
A single account is configured in this first harness.

Inspect the commands with:

    python3 -B social_cli.py --help

The owner-only CLI supports draft, list, status, approve, cancel, run-once,
review-batch, approve-batch and reconcile. Draft body enters on stdin,
not on the command line. due_at is UTC epoch seconds. Approval requires
the displayed exact digest plus explicit local confirmation. It is not a
substitute for MCP authorization. A disabled run-once cannot call the
provider.

For a campaign of up to 50 posts, pass a JSON array of existing draft IDs
through stdin to review-batch --ids-stdin --timezone Europe/Paris (or
another IANA zone available on the host). The output contains each text,
account/identity, UTC instant, local instant with numeric UTC offset, and
the estimated total reservation. The owner must review the entire output
before approving. Pass the same array to approve-batch APPROVAL_DIGEST
--ids-stdin --owner-confirmed. Any mismatch, missing item, changed identity,
cancellation or stale item aborts the entire approval transaction. Input
order does not change the digest; only exact reviewed requests are approved.
This is a trusted local action, never a gateway action. The estimate does
not guarantee the campaign fits all monthly limits or that a provider
will accept each post.

## Standalone periodic worker (candidate, off by default)

The implementation can be started only by a trusted local supervisor:

    python3 -B social_worker.py --directory PRIVATE_DIRECTORY --interval-seconds 30

The worker reads activation, configured owner, account identity and budget
from the private profile each tick. It processes at most one due approved
item, waits the configured 10–300 seconds after each completed tick, and
does not catch up in a burst after restart. A lifetime lock prevents two
supervisors or a concurrent manual run-once; a separate per-attempt lock
serializes claims and local reconciliation. A change to the authorized owner
cannot make the previous owner's records eligible. SIGTERM/SIGINT stops
after the current tick; a forced termination may leave a sending receipt.
Set enabled=false atomically to pause the next tick, and stop the supervisor
for operations that must exclude in-flight traffic. Neither a pause nor a
cancellation can recall a provider request already made. A private profile
or ledger error stops the process; the supervisor must use an appropriate
restart/backoff policy. The private health record contains only the last
tick timestamp and bounded status. It is not a real-time liveness guarantee;
monitor timestamp freshness and supervisor state. Lock files are persistent,
owner-only, and must not be deleted or replaced while processes are running.

After an uncertain or stranded sending receipt, independently inspect the
provider account and stop/pause the worker while reviewing. Only the local
operator can reconcile that exact ID and digest. Use reconcile ID DIGEST
--owner-confirmed --published-id PROVIDER_ID if actual delivery was verified,
or --confirmed-absent only if absence was independently established. The
provider ID is operator-supplied; the reconciliation command itself does not
query the provider. Keep the receipt unresolved if evidence is inconclusive.
Reconciliation preserves all existing budget reservations. This is not a
retry mechanism. Future approved items still expire when their late window
is exceeded.

This worker is not a provisioned production service. No generic supervisor
template is supplied with credentials, paths, or production run identity.

## Optional MCP gateway (candidate, off by default)

The private operator may provision the dedicated gateway directory using the
private installation profile. The owner digest must match the existing
MCP jobOwner calculation. Run the separate gateway process as that same
private state owner (no root):

    python3 -B social_gateway.py --directory PRIVATE_DIRECTORY

The socket must be owner-only; the gateway verifies peer credentials and
limits frames and page sizes. It exposes discover, draft, status, list,
cancel and request_review. No provider calls occur through the gateway. A stale socket
must be reconciled by the operator rather than blindly removed. The public
PHP transport checks the exact socket path, identity, type and permissions
before use, and bounds and projects received data. Its private config
social_enabled defaults to false. The tool registration adds separate
social:read and social:manage permissions on top of existing diagnostics
scope. Approval remains an independent exact-digest owner action; it
is not exposed through MCP. The worker remains separate from the gateway.

## Independent browser review (candidate, off by default)

ChatGPT can request a review of 1–50 exact existing draft IDs via
wikidebates_social_request_review. It receives a 30-minute HTTPS review
link, count, immutable batch digest and timestamps only. The review ID is
not a credential. Reuse the same review ID after an uncertain request:
the receipt is stable and never extends the expiration. Do not have the
MCP client open or submit the owner confirmation page on the owner's behalf.
The connector can read the approval timestamp on a repeated identical
request and the publication states via its existing read tool. There is
no MCP approve/confirm/publish operation.

The standalone WSGI application factory in social_review.py renders the
exact texts, destination account and immutable provider identity, UTC and
local schedule, total attempt reservation estimate, monthly cap and
activation state. Its GET cannot approve anything. POST requires a
separately authenticated owner, exact same Origin, bounded form, explicit
checkbox, a digest and HMAC CSRF token bound to the review profile and
expiry. No raw HTML from drafts is interpolated unescaped, no external
assets/scripts are loaded, and the page cannot be framed. The batch
approval and one-use receipt commit atomically in the same SQLite database.
Expiry, cancellation, prior approval, identity/cap/activation/profile
change or mismatched digest prevents approval. The page never publishes,
enables publication, increases the budget, or accesses provider tokens.
If the current schedule is slightly overdue it may be eligible immediately
after approval; the review explicitly warns about this.

Private deployment requirements, not fulfilled by this candidate:

- Provision a separate HTTPS review origin (not the MCP endpoint), an
  independent interactive OIDC application/client, confirmed owner identity,
  and secure login/session handling, including provider issuer, client,
  audience, expiry and subject verification. Do not accept the MCP client's
  bearer token for this browser surface. No development web server or public
  unauthenticated WSGI listener is provided.
- The trusted authenticated front end must set WSGI server variables
  REMOTE_USER to the verified raw OIDC subject and AUTH_TYPE to oidc.
  It must never derive either from untrusted HTTP headers; strip spoofable
  identity/forwarding headers and don't allow the upstream to be reached
  directly. Ensure trusted request scheme and exact host; verify these
  properties in private integration tests before enabling. The portable
  WSGI factory checks the server variables; it does not implement OIDC
  login, token verification, session issuance or the private hosting layer.
- Provision social-review.local.json (0600, same trusted private directory).
  Its shape is shown in social-review.example.json, disabled with fictional
  values. Generate a fresh random 256-bit CSRF key locally, never use the
  example key or share it in chat/MCP. Bind the independent owner subject
  hash to the same approved operator as the publication profile; verify the
  mapping. Select a dedicated origin, a supported IANA timezone and
  enabled=false until the private identity boundary is reviewed. The
  gateway's independent_browser discovery indicates configured review
  capability only, not a live authentication or service health check.
- Mount create_app(PRIVATE_DIRECTORY) using the existing reviewed production
  WSGI/identity infrastructure under the dedicated unprivileged social
  state owner. Review the trust boundary separately from the MCP runtime.
  Limit requests, reject wrong host and untrusted forwarding, and log only
  sanitized status, never draft content, CSRF, review URLs, auth headers
  or raw owner identifiers.
- Schema v2 adds campaign_reviews in an immediate transaction; existing
  v1 publication records and indexes remain unchanged. Back up the private
  ledger before migration and stop every old-version process; prior code
  rejects v2, so rollback needs a reviewed backup/restore and reconciliation
  plan, never downgrade after unaccounted external attempts. Bound the
  review ledger to 10,000 rows; explicit retention is still needed before
  scale. The disabled, unprovisioned candidate has no production effect.


## Next private integration milestone

1. Review and provision the now-implemented local OAuth flow and private
   profile. Confirm the exact provider callback/client type, owner-controlled
   forwarding or separately reviewed HTTPS callback, and successful live
   account verification before enabling any posting.
2. Review and validate the implemented opt-in read/manage MCP tools and
   local bridge, including PHP runtime validation and production ownership.
   Provision and test the independent interactive OIDC browser identity
   boundary and the implemented review application. Require explicit
   approval of the digest from the independently authenticated owner.
   Keep the gateway incapable of granting approval or posting.
3. Review and provision the implemented dedicated periodic worker with a
   global pause, independent of other workers. Verify its supervisor
   restart/backoff and monitoring, release identities and private run UID.
   Extend the initial ledger count ceiling with explicit retention and
   storage limits; review activation/revocation and local reconciliation.
   Map user-facing calendar selections to unambiguous UTC instants;
   the trusted batch review already displays UTC and selected local zone.
4. Update protected CI and private assembly inventory under the established
   review gates, including schema compatibility, rollback and synthetic tests.
   No automatic deployment or activation.
5. Confirm the provider account, verify the approved spending cap, and
   separately authorize a single live test post. A successful synthetic test
   does not establish real API access or publication.
6. Extend adapter capabilities for media and threads; then add the Instagram
   and LinkedIn implementations without duplicating queue/approval logic.
   Substack requires an official write API before an automated publication
   adapter can be provided.

Official X docs: https://docs.x.com/x-api/introduction
and https://docs.x.com/fundamentals/authentication/oauth-2-0/user-access-token
