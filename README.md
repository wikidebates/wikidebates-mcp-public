# Wikidebates MCP — public source

Portable PHP 8.4 service components and synthetic test suite for the Wikidebates MediaWiki 1.43 integration. This is a source candidate, not an installed service or a public administration endpoint.

## Repository boundary — read before developing

**This is the canonical development repository for portable MCP components**, including `collect-reports.py`, diagnostic projections, synthetic tests and Composer dependencies. Develop and validate changes to those components here first; do not maintain a second implementation in the private assembly. Site-specific profiles, credentials, permissions, provisioning and production release assembly remain in the private `wikidebates-mcp` repository. A successful public CI run is not production deployment authorization; use the existing private release procedure. Historical copies in CrawlerBurstProtection are not a development or deployment target.

## Dependency evolution

Composer constraints describe compatible version ranges, not a permanent allowlist of individual releases. The committed lock records the exact versions and source references for one tested release. Daily Dependabot Composer proposals update that lock; compatible patches/minors are grouped, SDK patches are separate because it is pre-1.0, and larger changes can be proposed separately. Every proposal still needs the regular protected CI including locked install, dependency audit and full tests. No production `composer update` and no automatically granted host permission. Changed dependencies must take the audited locked-install route, rather than reuse an old vendor directory; a source-only rehearsal with unchanged dependencies may still reuse vendor. The public source owns Composer update proposals to avoid duplicate independent update campaigns in the private assembly.

## Separation of code and deployment

This repository is an independent, sanitized source distribution. It does not contain the production installation profile, identity configuration, credentials, operational records, site-specific provisioning scripts or deployment credentials. The operator owns those separately. No production deployment is triggered by this repository's CI.

Runtime modules require a local `installation.local.php` in the private release directory. Its shape is documented in `installation.example.php`, whose values are fictional. Use an operator-provisioned regular file owned by the release owner with mode 0600. It is not an MCP input. If it is absent or invalid the runtime fails closed. Never place the release tree, test files, local profile or private authentication configuration in a web document root. `config.example.php` is a disabled example of the separate identity configuration; it is not a live configuration.

The first source export includes the service, bounded diagnostic and source metadata APIs, GitHub adapter and initial protection policy, maintenance queue protocol, editorial gateway and their available synthetic tests. The maintenance dispatcher uses a fixed reviewed catalog and checks script fingerprints before running anything; the catalog is not authorization for arbitrary shell commands. Site-specific installers, scheduling, release promotion and the production worker integration remain separate and are not part of this initial export.

## Editorial worker

The portable Python worker requires a separate `worker.local.json` in the same private release directory. Its fields are documented in `worker.example.json` (fictional values). The operator provisions this file with mode 0600, owned by the release account. It is not accepted from MCP requests or from an environment override. The spool must be a sibling of the release directory and the kit project must be outside the private release tree. Missing or invalid profiles fail closed. No site-specific scheduler or installer is included; the public workflow runs synthetic worker tests only.

## Aggregate diagnostic collector

The CLI collector uses `collector.local.json` in the same private release directory. Both Python and PHP validate its owner-only file and exact field schema. The profile supplies the local account, MediaWiki root, inherited deployment lock and the two expected database/wiki identities. The PHP collector also cross-checks the existing private installation profile; fixed FR/EN selectors, MySQL and empty prefix remain part of the reviewed integration contract. The example contains fictional values only. Scheduling, provisioning and any production integration tests remain private. Synthetic CI does not connect to a real wiki.

The bounded `cache_status` diagnostic reports counts for up to five allowlisted reason codes among the 30 most recent open records. Complete groups may also report minimum and maximum age in whole minutes at collection (0–5,256,000) and cumulative attempt count (1–1,000,000). Incomplete or invalid metadata yields null ranges independently of counts. These ages are historical observations; attempt counts are not specific to the current revision. No page or revision IDs, raw timestamps or ledger entries are included. A separate elapsed-parser-deadline code does not imply that a real preparation failure is resolved.

The `cache_policy` diagnostic reports two independent, strictly typed Reading configuration flags, `reading_fragments` and `reading_shared_requested`. Missing or malformed values are null rather than false. These CLI observations are not proof of effective HTTP admission, PHP-FPM parity, source provenance, producer drain or authorization to enable durable replay. The collector does not request cache generation, retries, purges or policy changes.

The read-only `dependency_index_status` task (catalog 16, scopes all/fr/en) uses the existing bounded CLI collector, deployment lock, private report and authenticated scalar projection. On the expected primary database it observes the optional dependency index's two control tables and graph epoch in one fixed nonlocking SELECT, with at most two result rows to detect conflicting controls. It does not read dependency rows, run a comparison or audit, install tables, repair, change cron, publish a generation or authorize readers. Missing optional tables, conflicting markers and malformed values are unavailable; they do not prevent the established collector or queued diagnostics. The phase distinguishes unmarked (not proof of empty storage), generation, build, audit and discard. `epoch_matches_observed` is equality at observation time, not a clean graph fence; `rows` and `checked` are stored counters bounded by the current 150000-row format, not a fresh count. Discard hides counters because its retained counters do not measure progress. Existing age and deployment checks remain mandatory. No schema/ownership certification, successful independent audit or reader contract is inferred. The separate reviewed maintenance receipts and audit/compare operations remain private and unchanged.

### Incident windows

The read-only `incident_windows` task uses the existing `wikidebates_execute` schema: scope `all`, page 1 for the current UTC calendar day, page 2 for yesterday, through page 10. The account-owned CLI collector reads only bounded, private `incident-…-alert.json` and `incident-…-update.json` archives in the fixed incident cache under the operating-system account's home. It publishes only allowlisted aggregate fields into the existing private report directory, at most once per five minutes. The ordinary window response contains no text diagnostics, request identities, URLs, credentials or command arguments. The separate `incident_requests` task uses the same day pagination and returns bounded request-family observations from the matching private text diagnostics. It preserves top-15 dynamic-URL counts (not all requests and not only successful responses), distinct IP maxima for a single listed URL, separately labeled recent-line samples with method/status and sample IP counts, and fixed Apache scoreboard/path-group aggregates. Only finite route/action/namespace labels, pagination/revision flags and counts cross the collector and PHP boundaries; no titles, arbitrary parameter values, IPs, hosts, raw log lines or incident IDs are exposed. A local scan prioritizes active-pressure windows over recent-saturation-only windows, capped at 100 paired files, 32 MiB and three seconds per refresh; missing, truncated, partial and uncollected details stay explicit. Historical special-page names do not prove an extension is currently installed, and neither samples nor cumulative origin latency establish per-family PHP-FPM cost or authenticated client origin. The web service re-projects those reports and never scans the archive or launches a process. Missing, partial, stale and scan-limited observations are explicit; overlapping windows and traffic coincidences do not establish causality. A result containing no pressure windows is not proof of uninterrupted availability. No new schedule, authentication scope, dependency, private profile or deployment permission is required.

### FPM monitoring source identity

The read-only `fpm_collector_sources` task (scope all, page 1) uses the
existing CLI collector tick to observe six fixed source files in the
account-owned FPM deployment cache directory, and the optional workload
marker. It reads no other filenames, follows no symlinks, accepts only
bounded owner-only regular files without hardlinks, checks file identity
before and after each read, and publishes one atomic private report.
Only finite availability states, byte sizes, owner-only modes, SHA-256
and Git blob SHA-1 fingerprints, observation time and marker state are
returned. The web service independently validates the report and refuses
stale fingerprints after 300 seconds. Missing/unsafe files are not zeros
or evidence that a cron is inactive. The marker alone does not establish
that the optional hook is executing, and matching fingerprints are not
proof of causality or notification policy. No script is executed or
changed, no new schedule, permissions, source inventory or OAuth scope.
The private report is optional and cannot interrupt the existing
collector or queued maintenance processing.

### Passive internal workload observations

The read-only `internal_workload_observations` task (scope all; pages
1–10, UTC days) captures the existing optional workload collector's
private latest.json on the existing MCP collection tick. It never runs
the workload probe itself. Only a fixed numeric projection of fresh
samples (at most 420 seconds old at capture) is retained, in 14 private
daily ring slots with at most 300 distinct sample times per day and
bounded file sizes. Expired slots are overwritten or removed on collection;
no raw commands, process identities, IPs, or new schedule. Repeated polls
do not create observations or refresh their time. Missing or invalid
sources do not manufacture zero CPU observations. The API independently
validates each compact row and provides its column and group order.
A current day's last sample older than 420 seconds is explicitly stale;
past UTC days are historical. The data are discrete, not full-window
coverage, and cannot authorize suppression or establish cause. Longer
term aggregate trends are not implemented by this task.

### Cumulative cgroup CPU intervals

The `cgroup_cpu_intervals` read-only task (all, UTC end day, pages 1–10)
adds CPU usage differences between the existing MCP collection ticks,
not new polls or processes. The CLI observes the root of the visible
cgroup-v2 mount (not proof of a host-wide namespace) and fixed service
and user-slice roles, bounded cpu.stat reads,
boot identity, directory identity and monotonic time. The first
observation is only a baseline. A reboot, changed root, reversed
counter, clock change or gap over 15 minutes is not zero CPU. Missing
or changed groups produce null deltas. A state-first atomic publication
avoids replaying overlapping intervals; interruption can leave a gap.
Private baseline identifiers are not returned by the web worker.
Up to 900 nonoverlapping intervals per UTC end day in 14 private
ring slots; page 1 becomes stale after 420 seconds. Parent and child
CPU counters overlap: use the explicit parent order, never add them.
SSH service accounting may omit user sessions and user/cron slices
can include unrelated work. CPU accounting is not host utilization,
external-request attribution or permission to suppress alerts.
No new schedule, scope, broker, probe privilege or source file.

### PHP request CPU windows

The `request_cpu_windows` read-only task (all, UTC start day, pages
1–10) joins the fixed Apache correlation and PHP-FPM access logs
locally under the existing CLI collection lock. It reads at most 8 MiB
from each active log, never a caller-selected path or archived log.
A 30-second lag and fixed five-minute completion slots avoid repeated
scans of a published window. Only unique request IDs within the bounded
inputs, matching method/status/completion time and reviewed wiki/script
mapping, qualify. Duplicate, missing and inconsistent IDs remain separate.
The report contains numeric wiki totals, API GET/POST subsets, estimated
CPU microseconds, unmeasured/other-script counts and bounded source
coverage. Raw identities, URLs, IPs, user agents and log lines are never
persisted or returned by this collector. CPU estimates are rounded from
duration times CPU percent; a request's whole cost belongs to its
completion slot, not necessarily the time it consumed CPU.
Bracketing timestamps do not prove complete coverage: late writes,
rotation, truncation and gaps remain possible. Missing measurements
are null, not zero. Up to 288 nonoverlapping windows per UTC start day
in 14 private daily slots; page 1 becomes stale after 720 seconds.
The web reader independently validates aggregates and totals.

New ten-column rows add two independent, exhaustive partitions of the
matched CPU and count: fixed path/script families (with the subset of
HTTP 403/418/429 responses) and Apache connection classes. The latter
use the logged effective client and actual connection peer only to
distinguish both-loopback, loopback-peer/other-client, non-loopback-peer
and unknown. New connection indices 4 and 5 distinguish membership
in a dated official Cloudflare IP range snapshot from other remote
peers. The source lists are https://www.cloudflare.com/ips-v4 and
https://www.cloudflare.com/ips-v6, reviewed on 2026-12-26; the snapshot
is limited to 30 days from 16:00 UTC that day. Renew it through the
existing source review and CI before expiry. Outside the validity
interval, use the existing unsplit index 2; historical rows are never
rewritten. IPv4-mapped IPv6 is normalized; only actual peer membership
counts, not the effective client address or headers. No runtime network
fetch, additional cron, authentication inference or firewall change.
No IP, username, URL or raw identity is exported. Neither
axis is authentication or proof of a particular protection extension.
FPM %r omits query parameters; index_uri is not proof of an ordinary
page, and wiki_other_title may contain other namespaces/actions. The
existing API GET/POST subset must be consistent with the api family.
Both axes describe the same treatments and must never be added
together. Legacy nine-column rows remain readable with details absent;
no retroactive classification is fabricated. Daily report size is
bounded at 4 MiB; validation rejects inconsistent partition totals.

The optional third partition identifies whether a matched request's
family came from an original Apache route label or the FPM script/path.
An updated Apache correlation LogFormat may append exactly
\"wd-route-v1:%<{WD_CPU_ROUTE}e:%<{WD_CPU_PAGINATION}e\" (literal quoted
field; escape those quotes in the enclosing Apache configuration).
Only the fixed server-produced labels are parsed. The UA remains a
single escaped quoted field; quoted text inside a UA cannot introduce a
route field. Older log lines and two-axis detail rows remain valid.
Script families for API/REST/load are unchanged. The new family indices
identify recognized index title prefixes and property/category
pagination parameter names seen in the original query. The labels are
not authoritative namespace resolution, nor absence of parameters,
authentication or evidence of any extension. No raw title/query values
are added to the correlation log. See the tested operator configuration
below; activate separately only after reviewing the deployed config.

The optional eleventh row field is positive account-session evidence
from the reviewed Wikidebates MediaWiki API hook (not enabled by this
release). The collector attempts a fixed read of
`/home/users/webmaster/files/wikidebates-technical-api-log/technical-api.log`, only under the
existing CLI lock. Require a mode 0700 directory and a regular
single-link 0600 file both owned by the collector, canonical path,
stable inode and size bounds, and read the whole active file up to 16 MiB / 200000 records.
There is no lock that would block or discard FPM appends. Any malformed
or duplicate marker invalidates all marker evidence for that observation.
A positive row is a subset of already unambiguous matched API requests:
same farm wiki, Apache ID and marker timestamp inside the Apache
interval and no later than FPM completion. Other matches with a marker
are counted as rejected, not positive. Only numeric aggregates per
wiki, source state and counts are returned; no IDs, account names or
individual markers. Missing, invalid, empty or unavailable files do
not interrupt ordinary request accounting. A readable file does not
prove that the hook is active, and missing markers do not identify
external visitors. Rotation and concurrent writes can cause omissions;
the journal and its directory are not tamper-proof against the FPM UID.
The location respects the existing FPM open_basedir; the former /var/log
marker location is not read. Rotate under the webmaster UID (logrotate su),
not root, with no privileged scripts in the user-writable tree. Positive markers
do not establish exclusive internal causation. Old nine/ten-column
rows remain unchanged. The separate operator configuration and
account allowlist require review and activation.

No new schedule, permissions, source files, origin proof or notification
changes. Missing or unsafe logs do not block existing collection.

#### Optional Apache route labels

Use mod_setenvif in the existing correlation configuration, not a new
journal or a replacement for the existing access logs. The original
request line and original environment are needed across internal
redirects. Encoded variants not recognized by these intentionally
bounded expressions remain unclassified. The title label is a prefix
observation, not parsed application input; duplicate literal title
keys fall back to index_uri. Do not use any of these labels for
blocking or suppressing notifications.

```apache
SetEnvIfExpr "%{THE_REQUEST} =~ m#^[A-Z]+ /wiki/[^ ?]+#" WD_CPU_ROUTE=wiki_other_title
SetEnvIfExpr "%{THE_REQUEST} =~ m#(?i)^[A-Z]+ /wiki/(?:special|sp%C3%A9cial|spezial|especial|speciale)(?::|%3a)#" WD_CPU_ROUTE=wiki_special
SetEnvIfExpr "%{THE_REQUEST} =~ m#(?i)^[A-Z]+ /wiki/(?:attribut|property|attributo|propiedad|propriedade|eigenschaft)(?::|%3a)#" WD_CPU_ROUTE=wiki_property
SetEnvIfExpr "%{THE_REQUEST} =~ m#(?i)^[A-Z]+ /wiki/(?:category|cat%C3%A9gorie|categor%C3%ADa|categoria|kategorie)(?::|%3a)#" WD_CPU_ROUTE=wiki_category
SetEnvIfExpr "%{THE_REQUEST} =~ m#^[A-Z]+ /(?:w/)?index[.]php(?:[? ]|$)#" WD_CPU_ROUTE=index_uri
SetEnvIfExpr "reqenv('WD_CPU_ROUTE') == 'index_uri' && %{QUERY_STRING} =~ m#(?i)(?:^|&)title=(?:special|sp%C3%A9cial|spezial|especial|speciale)(?::|%3a)#" WD_CPU_ROUTE=index_special_title
SetEnvIfExpr "reqenv('WD_CPU_ROUTE') == 'index_uri' && %{QUERY_STRING} =~ m#(?i)(?:^|&)title=(?:attribut|property|attributo|propiedad|propriedade|eigenschaft)(?::|%3a)#" WD_CPU_ROUTE=index_property_title
SetEnvIfExpr "reqenv('WD_CPU_ROUTE') == 'index_uri' && %{QUERY_STRING} =~ m#(?i)(?:^|&)title=(?:category|cat%C3%A9gorie|categor%C3%ADa|categoria|kategorie)(?::|%3a)#" WD_CPU_ROUTE=index_category_title
SetEnvIfExpr "%{THE_REQUEST} =~ m#^[A-Z]+ /(?:w/)?index[.]php(?:[? ]|$)# && %{QUERY_STRING} =~ m#(?i)(?:^|&)title=[^&]*(?:&[^&]*)*&title=#" WD_CPU_ROUTE=index_uri
SetEnvIfExpr "%{QUERY_STRING} =~ m#(?i)(?:^|&)(?:limit|offset|pagefrom|pageuntil)=#" WD_CPU_PAGINATION=seen
LogFormat "%{UNIQUE_ID}e %{begin:usec}t %{end:usec}t %v %a %{c}a %m %>s \"%{User-Agent}i\" \"wd-route-v1:%<{WD_CPU_ROUTE}e:%<{WD_CPU_PAGINATION}e\"" wd_correlation
```

Keep the existing GlobalLog scope and rotation. Verify the effective
configuration, syntax and a bounded anonymous projection after graceful
reload. If validation fails, restore the original correlation file.
The labels are compatible with the earlier parser, which ignores the
extra quoted field. No authentication or suppression changes.

#### Optional authentication-navigation observations (FR/EN pilot)

The same request CPU window can carry a twelfth field, a nonempty
numeric subset of matched FR/EN special-page requests with both the
original Apache route label and a new optional trailing field
`"wd-auth-v1:login:seen"`. Allowed title labels are exactly
`login`, `signup`, `mobile`, and `-` (unclassified).
The last component is `seen` or `-`, a positive observation of
a literal `returnto` or `returntoquery` key in the original URL
query, never its value. No POST body is inspected. Label absence,
unclassified titles, and no positive observation are not proof of
non-authentication traffic or parameter absence.

Each compact row contains wiki, title kind, GET/POST/OTHER method,
positive return-key flag, count, estimated CPU microseconds and the
subset of HTTP 403/418/429 counts and CPU. Only an unambiguous join
already classified as an original special route qualifies; API and
other scripts do not. At most 48 rows per window. Both readers validate
sorted unique keys and upper bounds against the special-family counts,
CPU and refusal subset and the original-route provenance totals. This
is a subset of the existing totals, not another additive workload.
The denominator is the sum of families 3 and 11; mixed old/new logs
must not be interpreted as full coverage. Rows with nine, ten or eleven
fields retain their exact prior meaning. No raw titles, URL values,
request IDs, IPs, user agents or new journal/schedule are introduced.

**Deployment order:** first install and verify both updated readers
through the existing reviewed source/deployment process with the
current Apache format unchanged. Only then review, test and enable
the optional finite label in the existing correlation LogFormat.
The older full-match parser will not accept the extra field. On
rollback, remove the extra Apache field before reverting the readers;
retain daily report history (new 12-field rows require the new reader).
Neither reader can authorize an Apache change, blocking, cache purge,
alert suppression or a live deployment. The exact operator-side label
configuration, syntax and real HTTP samples are separate prerequisites.

##### Candidate Apache label expressions

After the existing original-route and duplicate-title rules above, append
the following finite expressions. Keep their order, the current request
correlation format, GlobalLog and rotation. Recognize only the canonical
and reviewed French aliases; other encodings or languages are not
canonicalized here. The exact-title boundary excludes subpages and
lookalikes. Duplicate literal title parameters fall back to index_uri
under the existing rule. Encoded parameter names and POST data remain
unobserved; these labels are not a security or authentication decision.

```apache
SetEnvIfExpr "reqenv('WD_CPU_ROUTE') == 'wiki_special' && %{THE_REQUEST} =~ m#(?i)^[A-Z]+ /wiki/(?:special|sp%C3%A9cial)(?::|%3a)(?:userlogin|connexion|identification)(?:[? ]|$)#" WD_CPU_AUTH=login
SetEnvIfExpr "reqenv('WD_CPU_ROUTE') == 'wiki_special' && %{THE_REQUEST} =~ m#(?i)^[A-Z]+ /wiki/(?:special|sp%C3%A9cial)(?::|%3a)(?:createaccount|cr%C3%A9er(?:_|%20)un(?:_|%20)compte|cr%C3%A9eruncompte|cr%C3%A9ercompte)(?:[? ]|$)#" WD_CPU_AUTH=signup
SetEnvIfExpr "reqenv('WD_CPU_ROUTE') == 'wiki_special' && %{THE_REQUEST} =~ m#(?i)^[A-Z]+ /wiki/(?:special|sp%C3%A9cial)(?::|%3a)mobileoptions(?:[? ]|$)#" WD_CPU_AUTH=mobile
SetEnvIfExpr "reqenv('WD_CPU_ROUTE') == 'index_special_title' && %{QUERY_STRING} =~ m#(?i)(?:^|&)title=(?:special|sp%C3%A9cial)(?::|%3a)(?:userlogin|connexion|identification)(?:&|$)#" WD_CPU_AUTH=login
SetEnvIfExpr "reqenv('WD_CPU_ROUTE') == 'index_special_title' && %{QUERY_STRING} =~ m#(?i)(?:^|&)title=(?:special|sp%C3%A9cial)(?::|%3a)(?:createaccount|cr%C3%A9er(?:_|%20|[+])un(?:_|%20|[+])compte|cr%C3%A9eruncompte|cr%C3%A9ercompte)(?:&|$)#" WD_CPU_AUTH=signup
SetEnvIfExpr "reqenv('WD_CPU_ROUTE') == 'index_special_title' && %{QUERY_STRING} =~ m#(?i)(?:^|&)title=(?:special|sp%C3%A9cial)(?::|%3a)mobileoptions(?:&|$)#" WD_CPU_AUTH=mobile
SetEnvIfExpr "%{QUERY_STRING} =~ m#(?:^|&)(?:returnto|returntoquery)(?:=|&|$)#" WD_CPU_RETURN_KEY=seen
```

Append only this escaped quoted field to the existing correlation LogFormat:

```apache
\"wd-auth-v1:%<{WD_CPU_AUTH}e:%<{WD_CPU_RETURN_KEY}e\"
```

Include the preceding space within the format string. Do not copy a
second LogFormat or GlobalLog directive. The exact expressions above
were exercised in an isolated Apache 2.4.68 test server with an internal
rewrite and original-environment logging: 15/15 HTTP cases passed,
including pretty URLs, index.php GET and POST, French encoded aliases,
duplicate title, title lookalikes, subpages, escaped User-Agent, a
return-key-like value and encoded parameter names. No tested query or
POST value appeared in the emitted labels. This is a local synthetic
Apache test, not a production configuration validation. The installed
configuration must still be inspected and checked before any activation.

## Approved workflow dispatch (disabled by default)

The existing GitHub operation catalog optionally supports `workflow.dispatch`.
An operator must provision the separate OAuth scope
`wikidebates:github:workflow:dispatch` and an explicitly reviewed private
`github_workflow_dispatch_targets` map (empty by default). The map has at
most 20 aliases, each with exactly `name`, `repository_id`, `workflow_id`,
`filename` (basename of a workflow under .github/workflows), `head` and
`workflow_blob` (40-character approved Git SHA-1 fingerprints), and the
boolean `allow_private`. The latter requires explicit private-runner
budget approval; public standard CI is preferred. Never put real
installation profiles or credentials in this public repository.

This pilot is for reviewed diagnostic/test workflows without inputs or
production mutations. It is not a general deployment channel. It requests
an ephemeral token restricted to the exact repository and Actions:write,
Contents:read and Metadata:read, checks identity, workflow ID/path/state,
the reviewed workflow blob and exact main HEAD, and revokes the token.
GitHub dispatch takes a ref, not an atomic expected-SHA lease: a change
after preflight remains possible. The run identity is checked once when
an ID is returned. A mismatch or uncertain result is not success; never
use this pilot for privileged deployments. No arbitrary repository, ref,
inputs, URL or shell text is accepted from a tool caller.

Supply the configured alias as `target` and a stable unique 32-hex
`request_id`. Local serialization plus a durable started receipt prevents
a repeated request ID from issuing another dispatch, including an
ambiguous response or failed completion journal write. Inspect
`operation.workflow_dispatch_receipt` with that ID; never retry an unknown
outcome with a new ID. An accepted run is not a successful completed job.
The journal and lock are local, not a distributed GitHub idempotency
guarantee; retaining the audit journal is required. Existing read tools
can observe run status. Cancellation and raw-log export are not added.

Do not enable a target until the actual GitHub App grants, private budget
(if applicable), protected code, OAuth consent and authenticated release
are validated. No production config, permissions or scheduling changes
are performed by public CI.

## Test locally

Requires PHP 8.4, Composer, Python 3 and Git. The tests use fictional identity and filesystem fixtures; they do not need a live endpoint or real tokens.

```sh
composer install --no-dev --no-interaction --no-scripts --no-plugins --prefer-dist
composer audit --locked --no-dev --no-interaction
php test.php
php test-github-repository.php
php test-auth0-management-probe.php
php test-wikidebia.php
python3 -B test-maintenance-jobs.py
python3 -B test-installation-profile.py
python3 -B test-wikidebia-worker.py
python3 -B test-collect-reports.py
```

Public pull requests and pushes run the synthetic validation workflow with read-only repository permissions. Publishing a commit or passing CI does not authorize an installation on any server. A separate, protected release process is required.

### Blocked deployment reconciliation observation

The existing installation and deployment observations distinguish the latest mailbox receipt from the separately observed updater pointer. In installation status, `deployment` is the latest mailbox receipt, not the current updater state; `deployment_context` contains the pending pointer and `receipt_relation`. In deployment diagnostics, `receipt_relation` and `log_scope: mailbox_receipt_only` qualify the receipt and its log. `different_target` explicitly excludes the receipt as evidence of the pending target's outcome; `same_target_attempt_unverified` means equality of the Farm SHA only, never identity of the attempt. Missing receipts, missing target, unobservable and not-observed pointers remain distinct. Neither response establishes current progress, permission to resume, terminal success or failure for a pending attempt. Existing fields remain available for historical evidence.

The existing read-only deployment diagnostic can now project an independently recorded supersession of a blocked `updater_not_complete` receipt, if the installed worker supports it. The original failure and log remain unchanged. The observer checks exact current Farm/Core/Vector/Minerva revisions, bounded owner-only receipt files, matching original receipt and log digests, and the historical reconciliation timestamp. It returns only finite status, exact revisions and time, never private digests or log text. Missing, unsafe, mismatched or stale evidence is not success. No new write scope, request submission, lock acquisition or deployment authority is provided by this diagnostic; the worker must independently perform its local locked reconciliation and release validation. Synthetic tests only until the separately reviewed private assembly and worker are installed.

### Independent local administrative read (disabled by default)

The optional private `administration_read_socket` setting exposes one fixed `wikidebates_admin_cache_host_preflight` tool. It requires the existing authenticated principal and both diagnostics and administration-read OAuth scopes at the transport and handler boundaries. Only FR or EN can be selected. A root-owned Unix socket and independently protected parent directly below `/run` are required; no network endpoint or shell is accepted. The original access token is sent only to that local broker for independent validation and must never be logged or persisted. The response has a strict bounded allowlist and explicitly cannot establish CLI/FPM parity or authorize activation. The private broker, hardened service, scope provisioning, independent token policy, real FPM socket access and integrated deployment acceptance must be validated separately; the example setting is empty and no authority is enabled by merging this source.

### Paired cache policy observation (disabled by default)

The separate private `administration_pair_socket` option registers `wikidebates_admin_cache_policy_observation` only when explicitly configured. The socket must be protected and distinct from the host-preflight socket. Both existing diagnostics and administration-read scopes are required. The original verified access token is passed only to the independently authenticated local broker; callers can select only FR or EN, not a path, command, credential or timeout. Responses expose fixed mismatch labels and bounded facts, never configuration values, keys or digests. A matching diagnostic bootstrap does not authorize activation or prove source review, safe guards or drain. The paired exchange has a fixed 42-second absolute monotonic deadline and 4096-byte response limit; actual FPM, gateway and MCP client time limits must be validated before enabling the private feature. This source does not install or activate the broker or grant any permission. Existing host-preflight transport and default tool availability remain unchanged.


### Fixed Python diagnostic execution

The existing read-only maintenance queue also accepts `python_runtime` with `wiki` set to `fr` or `en` and an empty title. The wiki is only a request label for this host-level probe. The collector launches the exact release-local, catalog-fingerprinted Python program with the system interpreter, isolated mode and bytecode generation disabled. The result contains only bounded version components, implementation, isolation flags, non-root status and discoverability (not import or compatibility certification) of the two fixed packages `cryptography` and `jwt`. Use the existing process tool to retrieve the result; no shell, caller-supplied Python, filesystem path or new scope is exposed. The existing per-job time limit, deployment checks, queue cap, cancellation of queued jobs and release validation remain in force. This read-only task does not authorize maintenance writes, provision administrative services or enable local deployment submission. A source change or synthetic test is not evidence that the operation has been installed in production.


### Bounded redundant relation title census

The read-only maintenance queue supports `redundant_title_census` with
`wiki` set to `fr` or `en`, an empty title, integer `after` (0 through
4294967295), and integer `limit` (1 through 1000). Both numbers are
required for this task and forbidden for the other tasks. It executes
only the exact reviewed Core audit entrypoint and six source dependency
pins, including the separately reviewed compatible successor of the
target-maintenance dependency. The fixed CLI requests the exact wiki
identity and anonymous aggregate-only mode; the worker rejects receipts
with inconsistent cursor, classification, or non-mutation markers.
No titles, source text, per-page traces, arbitrary options or write
authorization are returned. The fixed Python runtime probe remains
available and retains its exact release-local program fingerprint.

Start with `wikidebates_submit(task="redundant_title_census", wiki="fr", after=0, limit=100)`
after the reviewed source is installed. Retrieve the result through
the existing process tool. Continue only from the successful returned
`after` value and stop at `end_reached=true`. Keep FR and EN independent.
Several live observations are not a sealed corpus snapshot. Unavailable
and ambiguous cases require separate review. The existing per-job time
limit, queue capacity, retention and deployment checks are unchanged.
This adapter does not provide an unattended exhaustive scan, a migration
writer or authorization to activate a release. Source tests use fixtures.

### Optional isolated Python client tools (not provisioned by this source)

The three separately scoped tools submit an exact Git artifact for independent review,
request execution of a previously confirmed review, and read completed result chunks.
All remain absent unless the private `python_client_socket` setting is explicitly
provisioned. The socket must be distinct from the existing administrative read
sockets, with a root-controlled parent and root-owned mode-0660 AF_UNIX
SOCK_SEQPACKET endpoint for the independently provisioned owner service. The
PHP sockets extension and appropriate restricted filesystem access are needed
only for the new transport. The owner must independently authenticate the
actual connecting UID and original signed access token; the public gateway
does not create that authority, install a listener, or grant execution.
The original read scope and one exact Python operation scope are required.

Submit injects the configured principal and checks the bounded manifest and
canonical input bytes. Dispatch takes only request ID and review SHA-256.
The response boundary checks exact operation-specific fields, receipt and
review hashes, and bounded output chunks. Candidate output is untrusted data,
not instructions or execution proof. A 25-second monotonic transport deadline
is a provisional HTTP-side bound, not a cancellation or whole-job deadline.
An unavailable dispatch must not be repeated; use result read and independent
reconciliation. The completed-result tool has no recovery or execution effect.
No shell, path parameter, production maintenance or service provisioning is
provided. Actual PHP-FPM, Unix peer, IdP, owner and supervisor acceptance is
required separately before enabling these tools.

### Automation claims in incident request diagnostics

The incident archive's historical counts are not a request authentication
record. `rawTotalRequests` counts parsed Apache requests, while
`totalRequests` historically omits requests selected by the mailer's old
internal-bot heuristic. The difference is exposed as
`legacy_excluded_requests`; the original `recognized_internal_excluded`
field is retained for compatibility. Neither is a confirmed automation count.
An absent or contradictory difference is unknown (null), not zero.

In `incident_requests`, the optional `api_post_sample_claims` object counts
only the already selected recent diagnostic lines for POST /w/api.php:

- `wikidebia_claimed`: the exact publication/verification User-Agent or the
  historical ChatGPT/wikidebia_update prefix at a token boundary.
- `pywikibot_claimed`: an explicit Pywikibot/version token.
- `other_or_unknown`: every remaining sampled API POST, including missing,
  malformed or conflicting labels.
- `http_500`: all HTTP 500 API POST sample lines, regardless of claim.

These are unverified claims, not identities. Wikidebia itself can use
Pywikibot, so a Pywikibot declaration cannot distinguish the two tools.
The first three counters partition sampled API POST lines only; HTTP 500
is a subset of that partition, not an additional traffic count. GET and
other endpoints are not part of this breakdown. No raw User-Agent, IP,
URL, token or account name is exported.

The sample has limited coverage and may already omit requests under the
historical heuristic; do not extrapolate it to all Apache traffic. Older
reports and missing sample sections return null. Invalid or inconsistent
breakdowns are discarded as unknown; the report becomes partial.

The separate `request_cpu_windows` task supplies bounded, positive-only
technical-account/session observations and CPU estimates. Its journal
does not identify the client tool. Presence does not establish dedicated
automation; absence proves nothing. Do not join aggregated windows to
individual sampled lines or subtract them from crawl counts.

This change does not alter Apache, CPU, PHP-FPM, crawl detection,
notification thresholds, or any protective exemption. The corrected alert
classifier requires per-request evidence from the reviewed authenticated
MediaWiki hook joined unambiguously to the exact Apache request (including
method, wiki and timestamps), plus an explicit approved-account/tool
mapping. Preserve raw volumes and server pressure independently. If
that evidence is absent or contradictory, keep the request in external
traffic scrutiny.

### Corrected monitor archive fields (optional)

Both `incident_windows` and `incident_requests` now pass the twelve fixed
new aggregate counters from the corrected schema-1 monitor archive.
Historical traffic keys retain exactly their prior meaning. A legacy archive
without the new fields omits them; a partial, malformed or contradictory
new ventilation projects nulls for the new fields, never synthetic zeros.
The Python collector and PHP response independently reject inconsistent
totals and non-integer/negative/out-of-range values. Confirmed POSTs remain
in the real total, HTTP 500 and estimated CPU counters; external includes
undetermined, not necessarily abusive. Claimed UA counts may overlap
confirmed and never imply exemption. The existing per-request CPU report
is independent; do not sum overlapping incident windows or add the
confirmed subset to total CPU. No identities or individual markers are
returned, no new report schedule or permission, and no alert policy change.
