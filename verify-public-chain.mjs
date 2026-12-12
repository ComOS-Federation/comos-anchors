#!/usr/bin/env node
// scripts/verify-public-chain.mjs
//
// Credential-free verifier for the federation's publicly disclosed hash chains
// (CO 569). It needs nothing but the public URL: no repo imports, no database,
// no secret. It implements the rule each chain PUBLISHES in its own `policy`
// block and nothing else; a ComOS test holds this script and that text together.
//
// Published at https://github.com/ComOS-Federation/comos-anchors beside the
// anchored heads, byte for byte, so anyone can run it without asking ComOS.
// Node only; nothing to install.
//
// Usage:
//   node verify-public-chain.mjs                         # key chain, production
//   node verify-public-chain.mjs --chain=track-record
//   node verify-public-chain.mjs --chain=tool-invocation-log
//   node verify-public-chain.mjs --base=http://localhost:8081
//   node verify-public-chain.mjs --anchor                # also check every publicly anchored head
//   node verify-public-chain.mjs --rule=co324            # the first published rule, for comparison
// Exit 0 only when every entry passes and the walked count equals head.seq.

import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';

export const GENESIS_HASH = '0'.repeat(64);
const DEFAULT_BASE = 'https://mcp.comos-federation.com';
// 1000 is the disclosure route's own page cap (entriesAfter); asking for more buys nothing.
const PAGE = 1000;

const TOKEN_RE = /^[\x21-\x7e]{1,200}$/;
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const HASH_RE = /^[0-9a-f]{64}$/;

const sha256Hex = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

/** Ed25519, or ES256 with a DER or raw 64-byte r||s signature — mirrors manager-key.ts verifySignature. */
function signatureVerifies(entry) {
  let key;
  try {
    key = crypto.createPublicKey(entry.public_key);
  } catch {
    return false;
  }
  const sig = Buffer.from(entry.signature, 'base64');
  const data = Buffer.from(entry.nonce, 'utf8');
  try {
    if (entry.alg === 'ed25519') return crypto.verify(null, data, key, sig);
    if (entry.alg === 'es256') {
      // 64 bytes = raw r||s (IEEE P1363); anything else is DER.
      return crypto.verify('sha256', data, { key, dsaEncoding: sig.length === 64 ? 'ieee-p1363' : 'der' }, sig);
    }
  } catch {
    return false;
  }
  return false;
}

/**
 * CO 676 — the key chain's published fixture rule (KEY_CHAIN_POLICY.fixture):
 * the release gate's sandbox root and the nodes under it. A disclosure that
 * carries `counts` labels exactly these entries `fixture: true`.
 */
export const KEY_FIXTURE_RE = /^co262-harness-root(-|$)/;

/**
 * Check a labelled key-chain disclosure: the label sits on exactly the entries
 * the rule matches, and `counts` (taken at the head it names) equals a recount.
 * Returns failures. A disclosure without `counts` (a pre-CO-676 hub) must carry
 * no label at all: labels without counts are never accepted.
 */
export function checkFixtureLabels(entries, counts) {
  const failures = [];
  if (counts === undefined || counts === null) {
    for (const e of entries) {
      if (e.fixture !== undefined) failures.push({ seq: e.seq, reason: 'entry carries a fixture label but the disclosure serves no counts' });
    }
    return failures;
  }
  for (const e of entries) {
    const want = KEY_FIXTURE_RE.test(String(e.manager_id));
    if (want && e.fixture !== true) failures.push({ seq: e.seq, reason: 'fixture entry is not labelled fixture: true' });
    if (!want && e.fixture !== undefined) failures.push({ seq: e.seq, reason: `entry outside the fixture rule carries fixture: ${JSON.stringify(e.fixture)}` });
  }
  const atHead = entries.filter((e) => e.seq <= counts.total);
  if (atHead.length !== counts.total) failures.push({ seq: counts.total, reason: `counts.total ${counts.total} but the walk holds ${atHead.length} entries at or below it` });
  const fixtures = atHead.filter((e) => KEY_FIXTURE_RE.test(String(e.manager_id))).length;
  if (fixtures !== counts.fixture) failures.push({ seq: counts.total, reason: `counts.fixture ${counts.fixture} but the walk recounts ${fixtures}` });
  return failures;
}

/**
 * One spec per disclosed chain. `hashArray` is the published canonical array;
 * `check` returns a failure reason or null. Unknown enum values FAIL CLOSED:
 * a new entry kind must reach the policy text and this table before it verifies.
 */
export const CHAINS = {
  key: {
    path: '/.well-known/key-attestation-chain',
    rules: {
      current: {
        hashArray: (e) => {
          const base = [e.seq, e.manager_id, e.event, e.kid, e.alg, e.public_key, e.nonce, e.signature, e.at, e.prev_hash];
          return e.principal === 'node' ? [...base, 'node'] : base;
        },
        check: (e) => {
          if (e.principal !== undefined && e.principal !== 'node') return `unknown principal '${e.principal}'`;
          // CO 676: a served label outside the hashed array — absent, or exactly true (placement is checkFixtureLabels').
          if (e.fixture !== undefined && e.fixture !== true) return `fixture label must be absent or true, found ${JSON.stringify(e.fixture)}`;
          if (e.event === 'bind' || e.event === 'rebind') {
            return signatureVerifies(e) ? null : 'retained signature does not verify against the retained public_key over the retained nonce';
          }
          if (e.event === 'journal_head') {
            // CO 506: unsigned by contract. Anything other than the '-' placeholders is malformed.
            return e.public_key === '-' && e.signature === '-' ? null : "journal_head entry must carry '-' for public_key and signature";
          }
          return `unknown event '${e.event}'`;
        },
      },
      // The first published rule, kept for comparison.
      co324: {
        hashArray: (e) => [e.seq, e.manager_id, e.event, e.kid, e.alg, e.public_key, e.nonce, e.signature, e.at, e.prev_hash],
        check: (e) => (signatureVerifies(e) ? null : 'retained signature does not verify against the retained public_key over the retained nonce'),
      },
    },
    kindOf: (e) => `${e.principal ?? 'manager'}/${e.event}`,
  },
  'track-record': {
    path: '/.well-known/track-record-chain',
    rules: {
      current: {
        hashArray: (e) => [
          e.seq, e.tenant_id, e.kind, e.platform, e.rail, e.counterparty, e.settlement_ref,
          e.amount_commitment, e.evidence_commitment, e.origin, e.at, e.appended_at, e.prev_hash,
        ],
        check: (e) => {
          if (!['settled', 'refund', 'complaint_unresolved', 'complaint_resolved', 'dispute_lost', 'owner_changed', 'impostor_decision'].includes(e.kind)) return `unknown kind '${e.kind}'`;
          if (!['coms', 'stripe', 'x402', 'none'].includes(e.rail)) return `unknown rail '${e.rail}'`;
          // CO 773, CO 814: rail "none" goes with kind "owner_changed" or "impostor_decision", and only with them.
          if ((e.kind === 'owner_changed' || e.kind === 'impostor_decision') !== (e.rail === 'none')) return `rail '${e.rail}' does not go with kind '${e.kind}'`;
          if (!['same_root', 'other_root', 'unattributed'].includes(e.counterparty)) return `unknown counterparty '${e.counterparty}'`;
          if (!['witnessed', 'backfilled'].includes(e.origin)) return `unknown origin '${e.origin}'`;
          for (const f of ['amount_commitment', 'evidence_commitment']) {
            if (e[f] !== '-' && !(typeof e[f] === 'string' && /^[0-9a-f]{64}$/.test(e[f]))) return `${f} is neither '-' nor a 64-hex commitment`;
          }
          for (const f of ['tenant_id', 'platform', 'settlement_ref']) {
            if (typeof e[f] !== 'string' || !TOKEN_RE.test(e[f])) return `${f} is not a 1–200 character printable-ASCII token`;
          }
          if (e.tenant_id !== e.tenant_id.toLowerCase()) return 'tenant_id is not lowercase';
          for (const f of ['at', 'appended_at']) {
            if (typeof e[f] !== 'string' || !ISO_RE.test(e[f]) || Number.isNaN(Date.parse(e[f]))) return `${f} is not a YYYY-MM-DDTHH:MM:SS.mmmZ timestamp`;
          }
          if (e.appended_at < e.at) return 'appended_at is earlier than at';
          return null;
        },
        // One entry per settlement event: the key a second occurrence would repeat.
        uniqueKey: (e) => `${e.tenant_id}\u0000${e.kind}\u0000${e.settlement_ref}`,
      },
    },
    kindOf: (e) => `${e.origin}/${e.kind}/${e.rail}/${e.counterparty}`,
  },
  // CO 784 — seals over the tool-invocation digest log. `seq` is the seal's own sequence number.
  'tool-invocation-log': {
    path: '/.well-known/tool-invocation-log',
    rules: {
      current: {
        hashArray: (e) => [e.seq, e.from_seq, e.to_seq, e.merkle_root, e.at, e.prev_hash],
        check: (e) => {
          if (!Number.isSafeInteger(e.from_seq) || !Number.isSafeInteger(e.to_seq) || e.from_seq < 1) return 'from_seq and to_seq must be positive integers';
          if (e.from_seq > e.to_seq) return 'from_seq is greater than to_seq';
          if (typeof e.merkle_root !== 'string' || !HASH_RE.test(e.merkle_root)) return 'merkle_root is not 64 lowercase hex characters';
          if (typeof e.at !== 'string' || !ISO_RE.test(e.at) || Number.isNaN(Date.parse(e.at))) return 'at is not a YYYY-MM-DDTHH:MM:SS.mmmZ timestamp';
          return null;
        },
        // Coverage is contiguous: the first seal starts at log seq 1, each later one where the last ended.
        follows: (prev, e) => {
          const expected = prev ? prev.to_seq + 1 : 1;
          return e.from_seq === expected ? null : `coverage break: from_seq ${e.from_seq}, expected ${expected}`;
        },
      },
    },
    kindOf: () => 'seal',
  },
};

/**
 * Walk entries (seq-ascending, complete from 1) against a rule. Collects EVERY
 * failure rather than stopping at the first, so a drifted rule reports its full
 * extent; linkage is always checked against the stored prev entry.
 */
export function verifyEntries(entries, head, chain = 'key', rule = 'current', window = null) {
  const spec = CHAINS[chain]?.rules[rule];
  if (!spec) throw new Error(`no rule '${rule}' for chain '${chain}'`);
  const failures = [];
  const kinds = {};
  // `window` = { after_seq, prev_hash } verifies a SLICE that starts after a known entry
  // (an incremental check from a head you already hold, or a captured test fixture).
  // Omitted ⇒ the walk must start at genesis.
  let prev = window ? window.prev_hash : GENESIS_HASH;
  let expected = window ? window.after_seq + 1 : 1;
  const firstSeq = expected;
  const seen = new Set();
  // The entry before this one, for rules that relate neighbours (spec.follows). Unknown at
  // the start of a window, so a sliced walk checks neighbours only within the slice.
  let before = null;
  for (const e of entries) {
    if (e === null || typeof e !== 'object' || !Number.isSafeInteger(e.seq) || typeof e.prev_hash !== 'string' || typeof e.entry_hash !== 'string' || !HASH_RE.test(e.entry_hash)) {
      failures.push({ seq: expected, reason: 'entry is not an object with an integer seq and 64-hex prev_hash / entry_hash' });
      expected += 1;
      continue;
    }
    if (spec.uniqueKey) {
      const k = spec.uniqueKey(e);
      if (seen.has(k)) failures.push({ seq: e.seq, reason: 'a settlement event appears twice — one entry per (tenant_id, kind, settlement_ref)' });
      seen.add(k);
    }
    if (e.seq !== expected) {
      failures.push({ seq: expected, reason: `sequence break: expected seq ${expected}, found ${e.seq}` });
      expected = e.seq; // resync so one gap is reported once
    }
    if (e.prev_hash !== prev) failures.push({ seq: e.seq, reason: 'prev_hash does not match the preceding entry_hash' });
    if (sha256Hex(JSON.stringify(spec.hashArray(e))) !== e.entry_hash) {
      failures.push({ seq: e.seq, reason: 'entry_hash does not match the recomputed hash' });
    }
    const why = spec.check(e);
    if (why) failures.push({ seq: e.seq, reason: why });
    if (spec.follows && (before || !window)) {
      const gap = spec.follows(before, e);
      if (gap) failures.push({ seq: e.seq, reason: gap });
    }
    before = e;
    const k = CHAINS[chain].kindOf(e);
    kinds[k] = (kinds[k] ?? 0) + 1;
    prev = e.entry_hash;
    expected += 1;
  }
  const walked = entries.length;
  const headSeq = head?.seq ?? 0;
  const lastSeq = firstSeq - 1 + walked;
  if (lastSeq !== headSeq) failures.push({ seq: lastSeq + 1, reason: `walk ended at seq ${lastSeq} but head.seq is ${headSeq} — a short read is a failure, never a pass` });
  if (head && walked > 0 && entries[walked - 1].entry_hash !== head.entry_hash) {
    failures.push({ seq: headSeq, reason: 'last walked entry_hash does not match head.entry_hash' });
  }
  return { ok: failures.length === 0, walked, head: head ?? null, kinds, failures };
}

export async function fetchChain(base, chain) {
  const url = `${base.replace(/\/$/, '')}${CHAINS[chain].path}`;
  const entries = [];
  let head = null;
  let policy = null;
  let counts;
  let after = 0;
  for (;;) {
    const res = await fetch(`${url}?after=${after}&limit=${PAGE}`);
    if (!res.ok) throw new Error(`${url} answered HTTP ${res.status}`);
    const body = await res.json();
    // A 200 that is not a disclosure (a proxy page, an empty object) must not read as an empty chain.
    if (body === null || typeof body !== 'object' || !('head' in body) || !Array.isArray(body.entries)) {
      throw new Error(`${url} did not answer with a { head, entries } disclosure`);
    }
    head = body.head ?? null;
    policy = body.policy ?? null;
    // CO 676: the first page's counts are taken at its head; the walk covers at least that far.
    if (counts === undefined) counts = body.counts ?? null;
    entries.push(...body.entries);
    if (body.entries.length > 0) after = body.entries[body.entries.length - 1].seq;
    // The route reads head and entries separately, so an append can land between them. Keep
    // paging until the walk has caught up with the head this very response reported —
    // otherwise a sound, busy chain would report a "short read".
    const caughtUp = !head || (entries.length > 0 && entries[entries.length - 1].seq >= head.seq);
    if (body.entries.length === 0 || caughtUp) break;
  }
  // If entries ran AHEAD of the reported head (appended after it was read), the head to
  // verify against is the last entry actually walked.
  if (head && entries.length > 0 && entries[entries.length - 1].seq > head.seq) {
    const last = entries[entries.length - 1];
    head = { ...head, seq: last.seq, entry_hash: last.entry_hash };
  }
  return { entries, head, policy, counts };
}

/**
 * Compare the walked chain against the PUBLIC anchor history. An internally consistent
 * chain proves nothing if the whole thing was rewritten — every hash would still link.
 * The anchor file lives in a git history this runtime cannot reach; every anchored
 * (seq, entry_hash) must still be the entry at that seq.
 */
export async function checkAnchors(entries, chain, anchorUrl) {
  const res = await fetch(anchorUrl);
  if (res.status === 404) return { ok: true, checked: 0, note: 'no anchor file published yet' };
  if (!res.ok) throw new Error(`${anchorUrl} answered HTTP ${res.status}`);
  const bySeq = new Map(entries.map((e) => [e.seq, e.entry_hash]));
  const lines = (await res.text()).split('\n').filter((l) => l.trim().length > 0);
  const mismatches = [];
  for (const line of lines) {
    const a = JSON.parse(line);
    const have = bySeq.get(a.seq);
    if (have !== a.entry_hash) mismatches.push({ seq: a.seq, anchored: a.entry_hash, served: have ?? null, anchored_at: a.anchored_at });
  }
  return { ok: mismatches.length === 0, checked: lines.length, mismatches };
}

async function main() {
  const arg = (name, dflt) => process.argv.find((a) => a.startsWith(`--${name}=`))?.split('=').slice(1).join('=') ?? dflt;
  const chain = arg('chain', 'key');
  const rule = arg('rule', 'current');
  const base = arg('base', DEFAULT_BASE);
  if (!CHAINS[chain]) throw new Error(`unknown chain '${chain}' — one of: ${Object.keys(CHAINS).join(', ')}`);
  const { entries, head, counts } = await fetchChain(base, chain);
  const result = verifyEntries(entries, head, chain, rule);
  if (chain === 'key') {
    const labelFailures = checkFixtureLabels(entries, counts);
    result.failures.push(...labelFailures);
    result.ok = result.ok && labelFailures.length === 0;
  }
  let anchors = null;
  if (process.argv.includes('--anchor')) {
    const anchorUrl = arg('anchor-url', `https://raw.githubusercontent.com/ComOS-Federation/comos-anchors/main/anchors/${CHAINS[chain].path.split('/').pop()}.jsonl`);
    anchors = await checkAnchors(entries, chain, anchorUrl);
    if (!anchors.ok) for (const m of anchors.mismatches) result.failures.push({ seq: m.seq, reason: `ANCHOR MISMATCH — head anchored ${m.anchored_at} as ${m.anchored} is served as ${m.served}` });
    result.ok = result.ok && anchors.ok;
  }
  const summary = { chain, rule, base, head_seq: head?.seq ?? 0, head_hash: head?.entry_hash ?? null, walked: result.walked, kinds: result.kinds, ...(counts ? { counts } : {}), anchors_checked: anchors ? anchors.checked : 'not requested (--anchor)', failures: result.failures.length };
  console.log(JSON.stringify(summary, null, 2));
  if (!result.ok) {
    const byReason = {};
    for (const f of result.failures) (byReason[f.reason] ??= []).push(f.seq);
    for (const [reason, seqs] of Object.entries(byReason)) {
      console.error(`FAIL ×${seqs.length}: ${reason} — first at seq ${seqs[0]}`);
    }
    process.exit(1);
  }
  console.log(`PASS — ${chain} chain verifies end to end under the '${rule}' rule`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(`verifier crashed: ${err?.message ?? err}`);
    process.exit(2);
  });
}
