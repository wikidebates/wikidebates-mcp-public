# Social publication — first portable foundation

Development candidate only. The optional draft/read/cancel MCP tools are
implemented but disabled by default; no production scheduler, live OAuth
authorization, private profile or live provider call is enabled by this change. The first adapter supports original text posts to the official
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
  for automatic replay. Manual reconciliation against the real provider
  is required before deciding whether any new publication is appropriate.
- X checks the actual authorized user ID before each POST and refuses
  account mismatch. HTTP redirects and automatic retries are disabled.
  The ledger stores only a bounded reason and provider ID, never raw
  provider error bodies or credentials. The initial text validation is
  deliberately conservative, not the full weighted X text algorithm.
- Monthly reservations use integer USD millionths, charged on attempts
  rather than on confirmed success. Failure or ambiguity retains the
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

The Python tests use temporary directories, local socket pairs and injected provider responses;
it must not connect to a real account. The existing pinned public workflow
is deliberately unchanged in this stage. Add the new test to the reviewed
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

The owner-only CLI supports draft, list, status, approve, cancel and
run-once. Draft body enters on stdin, not on the command line. due_at is
UTC epoch seconds. Approval requires the displayed exact digest plus
explicit local confirmation. It is not a substitute for MCP authorization.
A disabled run-once cannot call the provider.

## Optional MCP gateway (candidate, off by default)

The private operator may provision the dedicated gateway directory using the
private installation profile. The owner digest must match the existing
MCP jobOwner calculation. Run the separate gateway process as that same
private state owner (no root):

    python3 -B social_gateway.py --directory PRIVATE_DIRECTORY

The socket must be owner-only; the gateway verifies peer credentials and
limits frames and page sizes. It exposes only discover, draft, status, list
and cancel. No provider calls occur through the gateway. A stale socket
must be reconciled by the operator rather than blindly removed. The public
PHP transport checks the exact socket path, identity, type and permissions
before use, and bounds and projects received data. Its private config
social_enabled defaults to false. The tool registration adds separate
social:read and social:manage permissions on top of existing diagnostics
scope. Approval remains an independent exact-digest operator action; it
is not exposed through MCP. The worker remains separate from the gateway.

## Next private integration milestone

1. Review and provision the now-implemented local OAuth flow and private
   profile. Confirm the exact provider callback/client type, owner-controlled
   forwarding or separately reviewed HTTPS callback, and successful live
   account verification before enabling any posting.
2. Review and validate the implemented opt-in read/manage MCP tools and
   local bridge, including PHP runtime validation and production ownership.
   Design the separate publish-approval permission; require native or
   independently verified explicit approval of the digest before scheduling.
   Keep the first gateway incapable of granting approval or posting.
3. Add a dedicated periodic worker with a global pause, independent of
   existing wiki/administration and editorial workers. Extend the initial ledger count ceiling with explicit retention, bounded
   storage, request size and output, handle activation/revocation and reconciliation,
   and verify exact deployment/worker release identities. Map Europe/Paris
   calendar selections to unambiguous UTC instants; display local time.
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
