# Single-image publication: initial offline building block

Status: development candidate only; not connected to the publication path.
The existing text-only tool, review, worker, OAuth grant, limits and defaults
are unchanged. No live provider calls, account enrollment, or configuration
are part of this proposal.

## Included

`social_image.py` accepts one bounded, static, non-interlaced RGB/RGBA PNG in
memory. It computes a manifest with SHA-256, byte count, dimensions and MIME,
checks PNG structure, CRCs and bounded decompression, and validates that the
exact reviewed bytes are used when producing an X upload body. It handles
only an unambiguous ready-media receipt; asynchronous processing is refused.
It can prepare the subsequent post body with exactly one numeric media ID.
The payload preparation operations are pure with no HTTP requests, files,
shell, or approval. `social_image_stage.py` adds a separate owner-bound,
private SQLite staging ledger with exact size/hash, sequential bounded
chunks, byte-identical replay, immutable sealing, conservative quotas and
expiry of unsealed stages. Discarded IDs remain tombstones to prevent reuse.
Sealed bytes cannot be deleted by the staging interface; adoption and
retention must be reviewed together with publication-ledger integration.
No gateway can yet call this component.
The image check is deliberately narrow; it is not a full security audit of
image decoding. Preserve original bytes including provenance chunks. The
unit tests run with the existing offline publication suite and synthetic PNGs.

Official API references (reviewed 2027-01-01; verify again before any live use):

- https://docs.x.com/x-api/media/upload-media — one-shot image upload and ID.
- https://docs.x.com/x-api/posts/create-post — media IDs on Create Post.
- https://docs.x.com/x-api/media/create-media-metadata — accessible metadata.
- https://docs.x.com/x-api/getting-started/pricing — metered API operations.

## Required integration before enabling an image publication

1. Integrate and review a separate typed upload protocol (the local staging
   ledger is only the first private component): bounded bytes/chunk count,
   exact total length and hash, owner-bound immutable ID, idempotent identical
   chunks, nonoverlapping ranges, expiration, total storage and draft quotas,
   crash recovery and cancellation. The current text draft protocol is not a
   file-transfer interface. Do not allow arbitrary local paths, external URLs,
   shell access, remote fetching, or writes to the independent state by the
   caller. Verify request/framing bounds at every layer before choosing chunk
   sizes. Store binary data only in the independently owned private state.
2. Add a transactional ledger migration (schema-versioned, reviewed backup and
   restore), preserving existing text digests, receipts and reservations. Add
   a separate optional typed attachment manifest and accessible description to
   the immutable publication digest. A changed image or description must be a
   new draft. Validate the entire attachment before creating the draft, and
   retain exact bytes securely through the published/failed/uncertain state.
   Do not add a remote approve or publish operation.
3. Display the exact image and alternative text in the independent owner review
   page. Serve only immutable approved PNGs from a narrow authenticated
   same-origin route tied to that specific pending review and owner session;
   no third-party URL, file path, script, or general browsing endpoint. Review
   proxy and OIDC routing, cache no-store, CSP (only the narrowly required image
   source), content type and limits. Confirm must fail if bytes are absent or
   no longer match their manifest. No confirmation on the MCP caller's behalf.
4. Extend the worker only after committing the existing atomic claim and
   reserving a reviewed upper bound for **all** calls (identity verification,
   upload, metadata, post; any authorized status reads). Recheck the same
   approved hash immediately before upload and verify account identity. Use
   fixed HTTPS endpoints, no redirects or automatic retries, exact OAuth
   user scope documented for media and independently consented. Upload once,
   apply accessibility metadata if supported, then create the post with the
   returned validated unexpired media ID. Do not fall back to text-only if any
   image step fails. A pending/ambiguous upload or post halts the attempt;
   preserve the reservation, never automatically replay or silently reuse a
   provider media ID. An uncertain final post requires independent reconciliation.
5. Verify the provider's actual account eligibility, scope semantics, upload
   and metadata cost, available balance and provider-side cap. No purchase,
   auto-recharge, cap increase, or metered provider call is implicitly authorized.
   If tariffs or allowance cannot be verified, keep media publication disabled.
   Do not alter the existing activation defaults. The separate approval page
   must disclose image identity, exact post, destination, due time, and full
   maximum reservation before confirmation.
6. Add synthetic end-to-end gateway/ledger/browser/worker tests for incorrect
   owner, path and URL injection, oversized or malformed PNG, bad or missing
   chunk, altered bytes, wrong digest, independent approval refusal, expiry,
   replay, insufficient cap, wrong provider account, unsuccessful metadata,
   upload failure, uncertain response and no fallback post. Re-run text
   regressions and reviewed release gate, security checks, and independent
   permission tests before a separate production deployment decision.

This component is intentionally not an activated adapter. A live test is a
separate action gated on the completed integration, scope and cost review.
