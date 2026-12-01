#!/usr/bin/env node
// CapitolMath audit anchor verifier — standalone, no dependencies, Node 18 or later.
//
//   node verify.mjs proof.json            check an inclusion proof against the published root
//   node verify.mjs export.json           check an account export: its whole audit chain,
//                                         then its anchor proof
//   … --root <hex>                        compare with this root instead of fetching it
//   … --repo <owner/name>                 where anchors are published (default CapitolMath/audit-anchors)
//
// Deliberately shares no code with CapitolMath's application: it reimplements FORMAT.md
// from scratch, so agreeing with it means something.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export const LEAF_PREFIX = "capitolmath-audit-anchor-v1";
const sha = (...parts) => createHash("sha256").update(Buffer.concat(parts)).digest();

export const leafData = (orgId, seq, headHash) => `${LEAF_PREFIX}\n${orgId}\n${String(seq)}\n${headHash}`;
export const leafHash = (data) => sha(Buffer.from([0]), Buffer.from(data, "utf8")).toString("hex");
const nodeHash = (l, r) => sha(Buffer.from([1]), Buffer.from(l, "hex"), Buffer.from(r, "hex")).toString("hex");

export function merkleRoot(leaves) {
  if (leaves.length === 0) return createHash("sha256").digest("hex");
  if (leaves.length === 1) return leaves[0];
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return nodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

export const rootFromProof = (leaf, proof) =>
  proof.reduce((acc, s) => (s.side === "left" ? nodeHash(s.hash, acc) : nodeHash(acc, s.hash)), leaf);

// ── the audit chain ──

export function canonicalJson(v) {
  const norm = (x) =>
    x === null || typeof x !== "object" ? x
      : Array.isArray(x) ? x.map(norm)
      : Object.fromEntries(Object.keys(x).sort().map((k) => [k, norm(x[k])]));
  return JSON.stringify(norm(v));
}

/** One entry's hash, from the entry as the API and the export give it. */
export function entryHash(orgId, e) {
  const row = canonicalJson([
    orgId, String(e.seq), e.occurred_at, e.actor_type, e.actor_id, e.actor_ref, e.action, e.resource_type,
    e.resource_id, e.outcome, e.source_ip, e.user_agent, e.request_id, e.changes ?? [], e.metadata ?? {},
  ]);
  return createHash("sha256").update(`${e.prev_hash ?? ""}\n${row}`).digest("hex");
}

/** Problems with a chain given oldest first; empty means intact. */
export function verifyChain(orgId, entries) {
  const out = [];
  let prev = null, expect = 1n;
  for (const e of entries) {
    if (BigInt(e.seq) !== expect) out.push(`seq ${e.seq}: expected ${expect} — an entry is missing`);
    if ((e.prev_hash ?? null) !== prev) out.push(`seq ${e.seq}: prev_hash doesn't match the entry before`);
    if (entryHash(orgId, e) !== e.hash) out.push(`seq ${e.seq}: hash doesn't match its contents`);
    prev = e.hash;
    expect = BigInt(e.seq) + 1n;
  }
  return out;
}

// ── the published root ──

async function publishedRoot(repo, day) {
  const url = `https://raw.githubusercontent.com/${repo}/main/anchors/${day.slice(0, 4)}/${day}.json`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`No published anchor for ${day} at ${url} (${res.status}).`);
  return { root: (await res.json()).root, url };
}

/** Check a proof object: { day, org_id, seq, head_hash, leaf_hash, proof, root }. */
export async function verifyProof(p, { root, repo = "CapitolMath/audit-anchors" } = {}) {
  const problems = [];
  const leaf = leafHash(leafData(p.org_id, p.seq, p.head_hash));
  if (leaf !== p.leaf_hash) problems.push("the leaf doesn't match org_id, seq and head_hash");
  const computed = rootFromProof(leaf, p.proof);
  if (computed !== p.root) problems.push("the proof doesn't lead to the root it claims");
  let against = root ? { root, url: "--root" } : await publishedRoot(repo, p.day);
  if (computed !== against.root) problems.push(`the root doesn't match the one published for ${p.day} (${against.url})`);
  return { problems, root: computed, source: against.url };
}

async function main() {
  const args = process.argv.slice(2);
  const opt = (name) => (args.includes(`--${name}`) ? args[args.indexOf(`--${name}`) + 1] : undefined);
  const file = args.find((a, i) => !a.startsWith("--") && !["--root", "--repo"].includes(args[i - 1]));
  if (!file) {
    console.error("Usage: node verify.mjs <proof.json | export.json> [--root <hex>] [--repo <owner/name>]");
    process.exit(2);
  }
  const doc = JSON.parse(readFileSync(file, "utf8"));
  let problems = [];
  let proof = doc;

  if (doc.format === "capitolmath-account-export") {
    const orgId = doc.account.id, entries = doc.audit_log.entries;
    const chain = verifyChain(orgId, entries);
    problems.push(...chain);
    console.log(chain.length ? `✗ audit chain: ${chain.length} problem(s)` : `✓ audit chain: ${entries.length} entries intact`);
    for (const p of chain.slice(0, 20)) console.log(`    ${p}`);
    proof = doc.audit_log.anchor;
    if (!proof) {
      console.log("– no anchor proof in this export (the account's log hadn't been anchored yet)");
      process.exit(problems.length ? 1 : 0);
    }
    const anchored = entries.find((e) => String(e.seq) === String(proof.seq));
    if (!anchored || anchored.hash !== proof.head_hash) problems.push(`the anchored entry (seq ${proof.seq}) isn't in this chain`);
  }

  const r = await verifyProof(proof, { root: opt("root"), repo: opt("repo") });
  problems.push(...r.problems);
  console.log(
    r.problems.length
      ? `✗ anchor ${proof.day}: ${r.problems.join("; ")}`
      : `✓ anchor ${proof.day}: seq ${proof.seq} is included in root ${r.root.slice(0, 16)}…, as published (${r.source})`,
  );
  process.exit(problems.length ? 1 : 0);
}

if (import.meta.url === `file://${process.argv[1]}`) main().catch((e) => { console.error(e.message); process.exit(2); });
