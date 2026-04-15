#!/usr/bin/env node
/**
 * allowlist-cli — demonstration CLI for the Midnight ZK allowlist.
 *
 * Commands:
 *   generate-secret              Generate a random membership secret
 *   build-tree <secrets.json>    Build a Merkle tree from a JSON array of hex secrets
 *   prove <secret> <tree.json>   Generate a Merkle proof for a secret
 *   verify <secret> <proof.json> Verify a proof against a saved tree root
 *   nullifier <secret> <ctx>     Compute the nullifier for (secret, context)
 *   admin-commitment <secret>    Compute the admin commitment hash
 */

import * as fs from 'node:fs';
import { randomBytes } from 'node:crypto';
import { MerkleTree } from './merkle-tree.js';
import { hashLeaf, hashNullifier, hashAdminCommitment } from './poseidon.js';
import type { HashHex, MerklePath } from './types.js';

// ─── Helpers ────────────────────────────────────────────────────────────────

function toHex(buf: Buffer): HashHex {
  return '0x' + buf.toString('hex');
}

function usage(): never {
  console.log(`
allowlist-cli — ZK Allowlist Demo

Commands:
  generate-secret                  Generate a random 32-byte secret
  build-tree <secrets.json>        Build Merkle tree, save tree.json
  prove <secret> <tree.json>       Generate proof, save proof.json
  verify <secret> <proof.json>     Verify proof against tree root
  nullifier <secret> <context>     Compute nullifier hash
  admin-commitment <admin-secret>  Compute admin commitment
`);
  process.exit(1);
}

// ─── Commands ───────────────────────────────────────────────────────────────

function cmdGenerateSecret(): void {
  const secret = toHex(randomBytes(32));
  console.log(secret);
}

function cmdBuildTree(secretsFile: string): void {
  const secrets: string[] = JSON.parse(fs.readFileSync(secretsFile, 'utf-8'));
  const tree = new MerkleTree();

  for (const secret of secrets) {
    const leaf = hashLeaf(secret);
    const idx = tree.insertLeaf(leaf);
    console.log(`Inserted leaf ${idx}: ${leaf}`);
  }

  console.log(`\nRoot: ${tree.root}`);
  console.log(`Leaves: ${tree.leafCount}`);

  fs.writeFileSync('tree.json', JSON.stringify(tree.toJSON(), null, 2));
  console.log('Saved → tree.json');
}

function cmdProve(secret: string, treeFile: string): void {
  const data = JSON.parse(fs.readFileSync(treeFile, 'utf-8'));
  const tree = MerkleTree.fromJSON(data);
  const leaf = hashLeaf(secret);

  // Find the leaf index
  const leafIndex = tree.toJSON().leaves.indexOf(leaf);
  if (leafIndex === -1) {
    console.error('Secret not found in tree');
    process.exit(1);
  }

  const path = tree.getPath(leafIndex);
  const valid = tree.verifyPath(leaf, path);

  console.log(`Leaf index: ${leafIndex}`);
  console.log(`Leaf hash:  ${leaf}`);
  console.log(`Root:       ${tree.root}`);
  console.log(`Valid:      ${valid}`);

  fs.writeFileSync('proof.json', JSON.stringify(path, null, 2));
  console.log('Saved → proof.json');
}

function cmdVerify(secret: string, proofFile: string): void {
  const path: MerklePath = JSON.parse(fs.readFileSync(proofFile, 'utf-8'));
  const leaf = hashLeaf(secret);

  // Re-compute root from path
  let node = leaf;
  for (let i = 0; i < path.siblings.length; i++) {
    const { hashNode } = await import('./poseidon.js');
    node = path.pathIndices[i]
      ? hashNode(path.siblings[i], node)
      : hashNode(node, path.siblings[i]);
  }

  console.log(`Recomputed root: ${node}`);
  console.log(`Path length:     ${path.siblings.length}`);
}

function cmdNullifier(secret: string, context: string): void {
  console.log(hashNullifier(secret, context));
}

function cmdAdminCommitment(secret: string): void {
  console.log(hashAdminCommitment(secret));
}

// ─── Main ───────────────────────────────────────────────────────────────────

const [,, cmd, ...args] = process.argv;

switch (cmd) {
  case 'generate-secret':
    cmdGenerateSecret();
    break;
  case 'build-tree':
    cmdBuildTree(args[0] ?? usage());
    break;
  case 'prove':
    cmdProve(args[0] ?? usage(), args[1] ?? usage());
    break;
  case 'verify':
    cmdVerify(args[0] ?? usage(), args[1] ?? usage());
    break;
  case 'nullifier':
    cmdNullifier(args[0] ?? usage(), args[1] ?? usage());
    break;
  case 'admin-commitment':
    cmdAdminCommitment(args[0] ?? usage());
    break;
  default:
    usage();
}
