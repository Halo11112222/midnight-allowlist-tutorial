# Anonymous Membership Proofs: Allowlists, Voter Rolls & Gated Access on Midnight

**TL;DR:** This tutorial walks you through building a privacy-preserving allowlist on Midnight Network. Members prove they belong to a set without revealing *which* member they are. We'll build a Sparse Merkle Tree, write a ZK contract in Compact, and wire it all together with TypeScript.

---

## The Problem

Imagine you want to run a vote where only approved members can participate. Traditional approaches force a tradeoff:

- **Public allowlist:** Everyone can see who's on it. Privacy gone.
- **Centralized authority:** A server checks membership and issues tokens. Single point of failure, and the server knows everyone.
- **On-chain allowlist:** Same as public — the blockchain is transparent.

What if members could prove "I'm on the list" without revealing *which* entry is theirs? That's what zero-knowledge proofs give us.

## Architecture Overview

The system has three layers:

1. **Off-chain Sparse Merkle Tree** — stores member leaf hashes. Only the admin builds this; it never leaves their machine.
2. **On-chain contract** — holds the Merkle root and a set of spent nullifiers.
3. **Client-side proof generator** — each member computes their Merkle path locally and generates a ZK proof.

```
        ┌──────────────────────┐
        │   Member Secret (s)  │
        └─────────┬────────────┘
                  │  H("leaf:v1" ‖ s)
                  ▼
        ┌──────────────────────┐
        │      Leaf Hash       │
        └─────────┬────────────┘
                  │  insert into tree
                  ▼
        ┌──────────────────────┐
        │  Sparse Merkle Tree  │  ← off-chain, admin maintains
        │     (depth 20)       │
        └─────────┬────────────┘
                  │  root published
                  ▼
        ┌──────────────────────┐
        │   On-chain Root      │  ← public, immutable
        └─────────┬────────────┘
                  │  member generates proof
                  ▼
        ┌──────────────────────┐
        │  ZK Proof Verified   │  ← contract checks path + nullifier
        └──────────────────────┘
```

## Part 1: Sparse Merkle Trees

### What's a Merkle Tree?

A Merkle tree is a binary tree where each leaf is a hash of data, and each internal node is the hash of its two children. The root represents the entire dataset. If you change one leaf, the root changes completely.

### Why Sparse?

A standard Merkle tree with depth 20 has 2²⁰ (about 1 million) leaf slots. But we might only have 100 members. A sparse tree stores only the populated paths and uses precomputed "zero hashes" for empty subtrees.

```typescript
// Zero hashes: each level's hash of two empty children
// zeros[0] = H(0, 0)
// zeros[1] = H(zeros[0], zeros[0])
// ...
// zeros[20] = the root of a completely empty tree
```

This means the tree is efficient regardless of how many members you have.

### Inserting a Leaf

When you insert a leaf at index `i`, you:
1. Set `layers[0][i] = leafHash`
2. Walk up: compute parent = `H(left, right)` at each level
3. If a sibling doesn't exist, use the zero hash for that level

```typescript
insertLeaf(leafHash: HashHex): number {
  const index = this.leaves.length;
  this.leaves.push(leafHash);
  this.setNode(0, index, leafHash);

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
```

### Generating a Proof

A Merkle proof for leaf `i` is just the list of sibling hashes on the path from that leaf to the root, plus the direction (left/right) at each level.

```typescript
getPath(leafIndex: number): MerklePath {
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
```

The verifier recomputes the root from the leaf and the siblings. If it matches the on-chain root, the proof is valid.

## Part 2: Domain-Separated Hashing

Every hash in this system uses a **domain separator** — a constant tag prepended to the input. This prevents an attacker from reusing a hash computed for one purpose in a different context.

| Purpose | Tag | Formula |
|---------|-----|---------|
| Leaf | `"allowlist:leaf:v1"` | `H(tag ‖ secret)` |
| Tree node | `"allowlist:node:v1"` | `H(tag ‖ left ‖ right)` |
| Nullifier | `"allowlist:nullifier:v1"` | `H(tag ‖ secret ‖ context)` |
| Admin | `"allowlist:admin:v1"` | `H(tag ‖ adminSecret)` |

Without domain separation, a leaf hash could be mistaken for a node hash, or a nullifier could collide with an admin commitment.

In production on Midnight, these hashes use **Poseidon** — a hash function designed for ZK circuits. It's much cheaper to compute inside a SNARK than SHA-256 or BLAKE2. Our tutorial code uses BLAKE2s as a shim; swap it for Poseidon when you deploy.

## Part 3: The Compact Contract

Midnight smart contracts are written in **Compact**, a language designed for ZK circuits. Let's walk through the contract.

### Ledger State

```compact
export ledger merkle_root: Bytes<32>;
export ledger admin_commitment: Bytes<32>;
export ledger used_nullifiers: Set<Bytes<32>>;
```

- `merkle_root` — the current Merkle root, publicly visible.
- `admin_commitment` — hash of the admin's secret, so only the admin can update the root.
- `used_nullifiers` — a set preventing the same proof from being used twice.

### Witnesses

```compact
witness getSecret(): Bytes<32>;
witness getContext(): Bytes<32>;
witness getSiblings(): Vector<20, Bytes<32>>;
witness getPathIndices(): Vector<20, Boolean>;
witness getAdminSecret(): Bytes<32>;
```

Witnesses are private inputs that only the prover supplies. The contract never sees the actual values — it only sees the ZK proof that the values satisfy the constraints.

### The `verifyAndUse` Circuit

This is the heart of the system:

```compact
export circuit verifyAndUse(nullifier: Bytes<32>): [] {
  const secret = getSecret();
  const context = getContext();
  const siblings = getSiblings();
  const pathIndices = getPathIndices();

  // 1. Derive leaf from secret
  const leaf = persistentHash<Vector<2, Bytes<32>>>([
    pad(32, "allowlist:leaf:v1"), secret
  ]);

  // 2. Verify nullifier derivation
  const computed = persistentHash<Vector<3, Bytes<32>>>([
    pad(32, "allowlist:nullifier:v1"), secret, context
  ]);
  assert(computed == nullifier, "Nullifier mismatch");

  // 3. Walk the Merkle path (depth 20, unrolled)
  let node = leaf;
  // ... 20 levels of hashLevelNode calls ...
  
  // 4. Assert root matches
  assert(root == merkle_root.read(), "Membership proof invalid");

  // 5. Prevent replay
  assert(!used_nullifiers.member(disclose(nullifier)), "Already used");
  used_nullifiers.insert(disclose(nullifier));
}
```

Key points:

- The nullifier is **derived inside the circuit**, so the prover can't submit someone else's nullifier.
- The Merkle path is verified **inside the ZK circuit**, so the prover can't fake it.
- `disclose()` makes the nullifier public so the network can check and record it.

### Why Depth 20 Is Unrolled

Compact doesn't support loops in circuits (loops would make the proof size variable). So we manually write 20 `hashLevelNode` calls. It's verbose but ensures a fixed-size proof.

## Part 4: Nullifiers and Replay Prevention

A **nullifier** is a deterministic hash of `(secret, context)`. The same secret always produces the same nullifier for the same context, but different contexts produce different nullifiers.

This means:
- A member can vote in "election_v1" and "election_v2" (different contexts) with the same secret.
- But they can't vote twice in "election_v1" — the nullifier would already be in `used_nullifiers`.

The nullifier reveals *nothing* about which member produced it. It's unlinkable to the member's identity.

## Part 5: Full Lifecycle Walkthrough

### Step 1: Admin Setup

```bash
# Generate admin secret
ADMIN_SECRET=$(npx tsx src/cli.ts generate-secret)
# → 0x1a2b3c...

# Compute commitment
npx tsx src/cli.ts admin-commitment $ADMIN_SECRET
# → 0xdeadbeef...

# Call setup on-chain (once)
# contract.setup(commitment)
```

### Step 2: Register Members

```bash
# Each member generates a secret
MEMBER_A=$(npx tsx src/cli.ts generate-secret)
MEMBER_B=$(npx tsx src/cli.ts generate-secret)
MEMBER_C=$(npx tsx src/cli.ts generate-secret)

# Admin builds the tree
echo "[\"$MEMBER_A\", \"$MEMBER_B\", \"$MEMBER_C\"]" > secrets.json
npx tsx src/cli.ts build-tree secrets.json
# → Root: 0xabc123...

# Admin publishes root on-chain
# contract.setRoot(root)  (with admin secret as witness)
```

### Step 3: Member Proves Membership

```bash
# Member A generates their proof
npx tsx src/cli.ts prove $MEMBER_A tree.json
# → proof.json

# Compute nullifier for "vote_v1"
npx tsx src/cli.ts nullifier $MEMBER_A "vote_v1"
# → 0xf00ba2...

# Submit to contract
# contract.verifyAndUse(nullifier)  (with proof witnesses)
```

### Step 4: Contract Verification

The contract:
1. Receives the nullifier (public) and proof witnesses (private)
2. Recomputes the Merkle root from the proof
3. Checks the root matches `merkle_root`
4. Checks the nullifier hasn't been used
5. Records the nullifier

If all checks pass, the member's participation is verified without revealing who they are.

## Part 6: Testing

Our test suite covers:

- **Hash determinism** — same inputs always produce same outputs
- **Order sensitivity** — `H(a, b) ≠ H(b, a)` (prevents swap attacks)
- **Tree operations** — insertion, root changes, path generation
- **Path verification** — valid paths verify, tampered paths fail
- **Serialization** — trees survive JSON round-trips
- **Scale** — 100 leaves in a depth-20 tree

```bash
npm test
# ✓ 144 test cases passed
```

## What's Next?

To deploy this on Midnight's actual network:

1. **Replace the Poseidon shim** with `@midnight-ntwrk/compact-runtime`'s real Poseidon.
2. **Compile the contract** with the Midnight Compact compiler.
3. **Deploy** using the Midnight wallet SDK.
4. **Build a frontend** that runs the proof generation in the browser (WebAssembly).

The core logic doesn't change — only the hash function and deployment tooling.

## Key Takeaways

- **Sparse Merkle Trees** make large allowlists efficient. You only store populated paths.
- **Domain separation** prevents cross-purpose hash reuse. Always tag your hashes.
- **Nullifiers** give you replay protection without revealing identity.
- **Unrolled circuits** (no loops) are a Compact requirement. Embrace the verbosity.
- **Off-chain tree, on-chain root** — the best of both worlds. Privacy from off-chain computation, trustlessness from on-chain verification.

The complete source code, contract, and tests are available at [Halo11112222/midnight-allowlist-tutorial](https://github.com/Halo11112222/midnight-allowlist-tutorial).

---

*Built for the Midnight Network contributor bounty program. If you have questions or want to extend this (allowlist expiration, batch proofs, multi-admin), open an issue on the repo.*
