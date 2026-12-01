# CapitolMath audit anchors

Every CapitolMath account has an audit log: who did what in the account, including every
time CapitolMath staff opened it. Each entry is chained to the one before by a SHA-256
hash, and the database refuses to change or delete entries.

A hash chain shows tampering in the *middle* of a log. On its own it can't show that the
whole log was rewritten from some point on. So once a day we publish here **one
fingerprint**: a Merkle root over the latest entry of every account's log. Software
Heritage and the Internet Archive copy each commit, so the history can't be quietly
rewritten here either.

- `anchors/<yyyy>/<yyyy-mm-dd>.json` holds one day's anchor: the date, the root, and how many logs it covers.
- `FORMAT.md` sets out exactly how leaves and the tree are built.
- `verify.mjs` is a standalone verifier: Node 18 or later, no dependencies, sharing no code with CapitolMath's application.

The fingerprint names no one. Nobody can tell from it which accounts exist or what they did.

## Verifying

An account's Owners and Admins can download two things:

- **the proof** (Account → Audit log → *Download the proof*, or the `anchor` field of `GET /v1/audit-events`);
- **the whole account export** (Account → Export and close), which includes the log and its proof.

Then:

```
node verify.mjs audit-anchor-2026-10-01.json
node verify.mjs capitolmath-your-account-2026-10-01.json
```

The first command checks that your log's head on that day is a leaf of the tree whose root
is published here for that day. The second does the same, and first recomputes every hash
in your log, so you know the anchored entry really is the end of *your* chain. Pass
`--root <hex>` to check offline against a root you already hold.

## What this does and doesn't show

It shows that an account's log, up to the anchored entry, hasn't been rewritten since that
day's root was published.

It doesn't show that an event was never recorded in the first place. It also doesn't cover
entries made since the most recent anchor.

When an account is erased, 90 days after it closes, its leaves stay in CapitolMath's
records as bare hashes. That way older roots still recompute. A tombstone records how many
entries the erased log had, and its final hash.
