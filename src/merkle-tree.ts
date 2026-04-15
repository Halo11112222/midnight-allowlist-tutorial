/**
 * Sparse Merkle Tree implementation.
 *
 * Supports:
 *   - Configurable depth (default 20 → 2^20 ≈ 1M leaves)
 *   - Incremental leaf insertion
 *   - Merkle path generation for proof construction
 *   - Root computation
 *   - Serialization / deserialization
 *
 * The tree uses "zero hashes" for empty subtrees, so only populated
 * paths need to be stored in memory.
 */

import { hashNode, computeZeroHashes } from './poseidon.js';
import { HashHex, MerklePath, MerkleTreeData, TREE_DEPTH } from './types.js';

export class MerkleTree {
  readonly depth: number;
  private leaves: HashHex[] = [];
  /** Sparse storage: layers[level] → Map<index, hash> */
  private layers: Map<number, Map<number, HashHex>> = new Map();
  private zeroHashes: HashHex[];

  constructor(depth: number = TREE_DEPTH) {
    this.depth = depth;
    this.zeroHashes = computeZeroHashes(depth);
    for (let i = 0; i <= depth; i++) {
      this.layers.set(i, new Map());
    }
  }

  // ─── Accessors ──────────────────────────────────────────────────────────

  get leafCount(): number {
    return this.leaves.length;
  }

  get capacity(): number {
    return 2 ** this.depth;
  }

  get root(): HashHex {
    return this.getNode(this.depth, 0);
  }

  // ─── Core operations ────────────────────────────────────────────────────

  /**
   * Insert a leaf hash and return its index.
   */
  insertLeaf(leafHash: HashHex): number {
    if (this.leaves.length >= this.capacity) {
      throw new Error(`Tree is full (capacity: ${this.capacity})`);
    }
    const index = this.leaves.length;
    this.leaves.push(leafHash);
    this.setNode(0, index, leafHash);

    // Walk up to root
    let cur = index;
    for (let level = 0; level < this.depth; level++) {
      const parent = Math.floor(cur / 2);
      const left = this.getNode(level, parent * 2);
      const right = this.getNode(level, parent * 2 + 1);
      this.setNode(level + 1, parent, hashNode(left, right));
      cur = parent;
    }
    return index;
  }

  /**
   * Generate the Merkle proof for a leaf at the given index.
   */
  getPath(leafIndex: number): MerklePath {
    if (leafIndex < 0 || leafIndex >= this.leaves.length) {
      throw new Error(`Leaf index ${leafIndex} out of range`);
    }

    const siblings: HashHex[] = [];
    const pathIndices: boolean[] = [];
    let cur = leafIndex;

    for (let level = 0; level < this.depth; level++) {
      const siblingIndex = cur % 2 === 0 ? cur + 1 : cur - 1;
      siblings.push(this.getNode(level, siblingIndex));
      pathIndices.push(cur % 2 === 1); // true = right child
      cur = Math.floor(cur / 2);
    }

    return { siblings, pathIndices, leafIndex };
  }

  /**
   * Verify a Merkle path against the current root.
   */
  verifyPath(leafHash: HashHex, path: MerklePath): boolean {
    let node = leafHash;
    for (let i = 0; i < this.depth; i++) {
      node = path.pathIndices[i]
        ? hashNode(path.siblings[i], node)
        : hashNode(node, path.siblings[i]);
    }
    return node === this.root;
  }

  // ─── Serialization ──────────────────────────────────────────────────────

  toJSON(): MerkleTreeData {
    const layersObj: Record<number, Record<number, HashHex>> = {};
    for (const [level, map] of this.layers) {
      layersObj[level] = Object.fromEntries(map);
    }
    return { depth: this.depth, leaves: [...this.leaves], layers: layersObj };
  }

  static fromJSON(data: MerkleTreeData): MerkleTree {
    const tree = new MerkleTree(data.depth);
    tree.leaves = [...data.leaves];
    for (const [levelStr, inner] of Object.entries(data.layers)) {
      const level = Number(levelStr);
      const map = new Map<number, HashHex>();
      for (const [idxStr, hash] of Object.entries(inner)) {
        map.set(Number(idxStr), hash);
      }
      tree.layers.set(level, map);
    }
    return tree;
  }

  // ─── Private helpers ────────────────────────────────────────────────────

  private getNode(level: number, index: number): HashHex {
    const layer = this.layers.get(level);
    if (layer?.has(index)) return layer.get(index)!;
    return this.zeroHashes[level];
  }

  private setNode(level: number, index: number, hash: HashHex): void {
    let layer = this.layers.get(level);
    if (!layer) {
      layer = new Map();
      this.layers.set(level, layer);
    }
    layer.set(index, hash);
  }
}
