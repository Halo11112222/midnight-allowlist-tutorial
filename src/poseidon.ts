/**
 * Poseidon hash utilities for the allowlist.
 *
 * In production you would use the real Poseidon implementation from
 * `@midnight-ntwrk/compact-runtime`. For this tutorial we use a
 * simplified wrapper that delegates to a WASM-backed Poseidon.
 *
 * Install:  npm install @midnight-ntwrk/compact-runtime
 */

import { HashHex, TREE_DEPTH } from './types.js';

// ─── Placeholder Poseidon shim ──────────────────────────────────────────────
// Replace this with the real Poseidon from the Midnight SDK.
// The shim uses a simple BLAKE2s-based fallback so the tutorial code
// compiles and runs without the full ZK toolchain.

import { createHash } from 'node:crypto';

function blake2sHex(data: Buffer): HashHex {
  return '0x' + createHash('blake2s256').update(data).digest('hex');
}

/** Domain-separated leaf hash: H("allowlist:leaf:v1" ‖ secret) */
export function hashLeaf(secret: HashHex): HashHex {
  const tag = Buffer.from('allowlist:leaf:v1');
  const buf = Buffer.concat([tag, Buffer.from(secret.slice(2), 'hex')]);
  return blake2sHex(buf);
}

/** Domain-separated node hash: H("allowlist:node:v1" ‖ left ‖ right) */
export function hashNode(left: HashHex, right: HashHex): HashHex {
  const tag = Buffer.from('allowlist:node:v1');
  const buf = Buffer.concat([
    tag,
    Buffer.from(left.slice(2), 'hex'),
    Buffer.from(right.slice(2), 'hex'),
  ]);
  return blake2sHex(buf);
}

/**
 * Compute the "zero hashes" for each level of an empty tree.
 * zeroHashes[0] = H(0), zeroHashes[1] = H(zeroHashes[0], zeroHashes[0]), etc.
 */
export function computeZeroHashes(depth: number = TREE_DEPTH): HashHex[] {
  const zeros: HashHex[] = [];
  zeros[0] = blake2sHex(Buffer.alloc(32));
  for (let i = 1; i <= depth; i++) {
    zeros[i] = hashNode(zeros[i - 1], zeros[i - 1]);
  }
  return zeros;
}

/**
 * Derive a nullifier: H("allowlist:nullifier:v1" ‖ secret ‖ context)
 */
export function hashNullifier(secret: HashHex, context: string): HashHex {
  const tag = Buffer.from('allowlist:nullifier:v1');
  const ctxHash = blake2sHex(Buffer.from(context));
  const buf = Buffer.concat([
    tag,
    Buffer.from(secret.slice(2), 'hex'),
    Buffer.from(ctxHash.slice(2), 'hex'),
  ]);
  return blake2sHex(buf);
}

/**
 * Derive admin commitment: H("allowlist:admin:v1" ‖ adminSecret)
 */
export function hashAdminCommitment(adminSecret: HashHex): HashHex {
  const tag = Buffer.from('allowlist:admin:v1');
  const buf = Buffer.concat([tag, Buffer.from(adminSecret.slice(2), 'hex')]);
  return blake2sHex(buf);
}
