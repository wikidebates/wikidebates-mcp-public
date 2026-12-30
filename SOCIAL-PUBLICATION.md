# Social publication — first portable foundation

Development candidate only. No production scheduler, MCP tool registration,
OAuth authorization, private profile or live provider call is enabled by
this change. The first adapter supports original text posts to the official
X API, including text containing URLs. Media, threads, replies, DMs and
analytics are intentionally not included.

## Boundaries

- The queue is provider-independent and stores one immutable publication
  per request ID: owner digest, platform, account alias, immutable provider
  identity, text and UTC due time. A future adapter implements the same
  validate/publish contract. The synthetic second-provider test is not a
  real integration.
- The owner-only CLI is a local integration harness, not a remote MCP
  gateway. Never expose it via generic terminal, a public URL, or user
  supplied paths. Future MCP tools derive the owner from the existing
  verified identity, never from tool arguments.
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

The test suite uses temporary directories and injected provider responses;
it must not connect to a real account. The existing pinned public workflow
is deliberately unchanged in this stage. Add the new test to the reviewed
CI inventory and update private source allowlists before activating an
integration. The standalone worker/harness has no production effect.

## Private local harness (not installation instructions)

A separately provisioned 0700 directory owned by the worker account is
required. Place an owner-only 0600 local profile named social.local.json
there; the exact shape is shown in social.example.json with fictitious
identifiers. The profile must remain outside source control. The database
is created as 0600. A live run additionally requires an owner-only
x-access-token file obtained via the official OAuth 2.0 user authorization;
never paste tokens into tool inputs, chat, shell arguments or logs.
The current harness does not implement OAuth enrollment or token renewal.
Keep enabled=false and cap=0 until the private integration is reviewed.
A single account is configured in this first harness.

Inspect the commands with:

    python3 -B social_cli.py --help

The owner-only CLI supports draft, list, status, approve, cancel and
run-once. Draft body enters on stdin, not on the command line. due_at is
UTC epoch seconds. Approval requires the displayed exact digest plus
explicit local confirmation. It is not a substitute for MCP authorization.
A disabled run-once cannot call the provider.

## Next private integration milestone

1. Implement OAuth 2.0 Authorization Code + PKCE, account verification,
   state validation, and refresh-token rotation with a protected secret
   store. Request only tweet.read, tweet.write, users.read and offline.access.
   Review the exact provider callback and client type before registering.
2. Add explicitly gated social tools in the existing MCP service and a
   tightly bounded private worker bridge. Use separate read, draft/manage
   and publish-approval permissions; require native or independently verified
   explicit approval of the digest before scheduling. Bind all account
   selection to the operator's reviewed profile.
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
