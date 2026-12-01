# Anchor format, version 1

## Leaf

One leaf per account, from its audit log's latest entry at the time the anchor is made:

```
leaf bytes = UTF-8 of "capitolmath-audit-anchor-v1\n<account id>\n<seq>\n<hash>"
leaf hash  = SHA-256(0x00 ‖ leaf bytes)
```

- `<account id>` is the `id` in the account export.
- `<seq>` is the entry's sequence number, in decimal.
- `<hash>` is the entry's `hash`, as 64 lowercase hex characters.

## Tree

The tree follows RFC 6962 (Certificate Transparency), section 2.1:

- Leaves are sorted by leaf hash, compared as lowercase hex strings.
- `node hash = SHA-256(0x01 ‖ left ‖ right)`.
- A tree of n > 1 leaves splits at k, the largest power of two smaller than n. The first k leaves form the left subtree and the rest form the right.
- The root of one leaf is that leaf's hash. The root of no leaves is SHA-256 of the empty string.

## Proof

An inclusion proof lists the sibling hashes from the leaf up to the root, each marked
`left` or `right`. To recompute the root, start from the leaf hash. For each step,
hash `0x01 ‖ sibling ‖ current` if the sibling is on the left, or `0x01 ‖ current ‖ sibling`
if it's on the right.

## Audit entry hash

Each entry's `hash` is computed as follows. The anchored `hash` is the last of these.

```
SHA-256( prev_hash (empty for the first entry) ‖ "\n" ‖ canonical JSON of
  [account id, seq (string), occurred_at, actor_type, actor_id, actor_ref, action,
   resource_type, resource_id, outcome, source_ip, user_agent, request_id,
   changes (default []), metadata (default {})] )
```

Canonical JSON is `JSON.stringify` with every object's keys sorted, recursively.

## Daily file

```json
{ "date": "2026-10-01", "root": "<hex>", "chains": 12,
  "tree": "rfc6962-sha256", "leaf": "capitolmath-audit-anchor-v1", "made_at": "<ISO time>" }
```
