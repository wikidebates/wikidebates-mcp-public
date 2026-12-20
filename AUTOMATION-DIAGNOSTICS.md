# Automation claims in incident request diagnostics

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
notification thresholds, or any protective exemption. A future alert
classifier needs per-request evidence from the reviewed authenticated
MediaWiki hook joined unambiguously to the exact Apache request (including
method, wiki and timestamps), plus an explicit approved-account/tool
mapping. Preserve raw volumes and server pressure independently. If
that evidence is absent or contradictory, keep the request in external
traffic scrutiny.

## Corrected monitor archive fields (optional)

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
