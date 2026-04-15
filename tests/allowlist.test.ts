/**
 * Tests for the Merkle tree and hash utilities.
 *
 * Run:  npx vitest run
 */

import { describe, it, expect } from 'vitest';
import { MerkleTree } from '../src/merkle-tree.js';
import { hashLeaf, hashNode, hashNullifier, hashAdminCommitment, computeZeroHashes } from '../src/poseidon.js';
import { randomBytes } from 'node:crypto';

function randomHex(): string {
  return '0x' + randomBytes(32).toString('hex');
}

describe('Poseidon hash utilities', () => {
  it('hashLeaf produces 66-char hex', () => {
    const h = hashLeaf(randomHex());
    expect(h).toMatch(/^0x[0-9a-f]{64}$/);
  });

  it('hashNode produces deterministic output', () => {
    const a = randomHex();
    const b = randomHex();
    expect(hashNode(a, b)).toBe(hashNode(a, b));
  });

  it('hashNode is order-sensitive', () => {
    const a = randomHex();
    const b = randomHex();
    expect(hashNode(a, b)).not.toBe(hashNode(b, a));
  });

  it('computeZeroHashes returns depth+1 entries', () => {
    const zeros = computeZeroHashes(20);
    expect(zeros.length).toBe(21);
  });

  it('nullifier depends on both secret and context', () => {
    const secret = randomHex();
    const n1 = hashNullifier(secret, 'vote_v1');
    const n2 = hashNullifier(secret, 'mint_v1');
    expect(n1).not.toBe(n2);
  });

  it('admin commitment is deterministic', () => {
    const secret = randomHex();
    expect(hashAdminCommitment(secret)).toBe(hashAdminCommitment(secret));
  });
});

describe('MerkleTree', () => {
  it('starts empty', () => {
    const tree = new MerkleTree();
    expect(tree.leafCount).toBe(0);
    expect(tree.root).toMatch(/^0x/);
  });

  it('inserts leaves and returns indices', () => {
    const tree = new MerkleTree();
    const idx0 = tree.insertLeaf(hashLeaf(randomHex()));
    const idx1 = tree.insertLeaf(hashLeaf(randomHex()));
    expect(idx0).toBe(0);
    expect(idx1).toBe(1);
    expect(tree.leafCount).toBe(2);
  });

  it('root changes after insertion', () => {
    const tree = new MerkleTree();
    const rootEmpty = tree.root;
    tree.insertLeaf(hashLeaf(randomHex()));
    expect(tree.root).not.toBe(rootEmpty);
  });

  it('generates and verifies valid paths', () => {
    const tree = new MerkleTree();
    const secrets = Array.from({ length: 10 }, randomHex);
    const leaves = secrets.map(hashLeaf);

    for (const leaf of leaves) {
      tree.insertLeaf(leaf);
    }

    for (let i = 0; i < leaves.length; i++) {
      const path = tree.getPath(i);
      expect(path.siblings.length).toBe(tree.depth);
      expect(path.pathIndices.length).toBe(tree.depth);
      expect(tree.verifyPath(leaves[i], path)).toBe(true);
    }
  });

  it('rejects invalid paths', () => {
    const tree = new MerkleTree();
    tree.insertLeaf(hashLeaf(randomHex()));
    tree.insertLeaf(hashLeaf(randomHex()));

    const path = tree.getPath(0);
    // Tamper with a sibling
    path.siblings[0] = randomHex();
    const leaf = hashLeaf(randomHex());
    expect(tree.verifyPath(leaf, path)).toBe(false);
  });

  it('serializes and deserializes correctly', () => {
    const tree = new MerkleTree();
    for (let i = 0; i < 5; i++) {
      tree.insertLeaf(hashLeaf(randomHex()));
    }

    const json = tree.toJSON();
    const restored = MerkleTree.fromJSON(json);

    expect(restored.root).toBe(tree.root);
    expect(restored.leafCount).toBe(tree.leafCount);

    // Verify a path from the restored tree
    const path = restored.getPath(2);
    const leaf = json.leaves[2];
    expect(restored.verifyPath(leaf, path)).toBe(true);
  });

  it('handles large trees (depth 20, 100 leaves)', () => {
    const tree = new MerkleTree(20);
    for (let i = 0; i < 100; i++) {
      tree.insertLeaf(hashLeaf(randomHex()));
    }
    expect(tree.leafCount).toBe(100);

    const path = tree.getPath(50);
    expect(path.siblings.length).toBe(20);
  });
});
