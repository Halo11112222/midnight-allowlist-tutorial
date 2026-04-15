/**
 * Type definitions for the allowlist tutorial.
 */

/** Hex-encoded hash string (66 chars: "0x" + 64 hex digits). */
export type HashHex = string;

/** Depth of the Sparse Merkle Tree. */
export const TREE_DEPTH = 20 as const;

/** A Merkle path: sibling hashes from leaf to root. */
export interface MerklePath {
  siblings: HashHex[];
  pathIndices: boolean[]; // true = right child
  leafIndex: number;
}

/** Serialized tree data for persistence. */
export interface MerkleTreeData {
  depth: number;
  leaves: HashHex[];
  layers: Record<number, Record<number, HashHex>>;
}
