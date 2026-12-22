// Two Merkle trees:
//  - PoseidonTree: the voter registration tree, proven inside the circuit.
//  - BoardLog: SHA-256 tree over bulletin-board entries, for voter receipts.
import { poseidon, sha256 } from './crypto.mjs';

export class PoseidonTree {
  constructor(depth, leaves = []) {
    this.depth = depth;
    this.zeros = [0n];
    for (let i = 1; i <= depth; i++) this.zeros.push(poseidon([this.zeros[i - 1], this.zeros[i - 1]]));
    this.leaves = [];
    for (const l of leaves) this.insert(l);
  }

  insert(leaf) {
    if (this.leaves.length >= 2 ** this.depth) throw new Error('tree full');
    this.leaves.push(BigInt(leaf));
    this._layers = null;
    return this.leaves.length - 1;
  }

  layers() {
    if (this._layers) return this._layers;
    const layers = [this.leaves.slice()];
    for (let d = 0; d < this.depth; d++) {
      const cur = layers[d];
      const next = [];
      for (let i = 0; i < cur.length; i += 2) {
        next.push(poseidon([cur[i], i + 1 < cur.length ? cur[i + 1] : this.zeros[d]]));
      }
      layers.push(next);
    }
    return (this._layers = layers);
  }

  root() {
    const top = this.layers()[this.depth];
    return top.length ? top[0] : this.zeros[this.depth];
  }

  path(index) {
    const layers = this.layers();
    const pathElements = [];
    const pathIndices = [];
    let i = index;
    for (let d = 0; d < this.depth; d++) {
      const sib = i ^ 1;
      pathElements.push(sib < layers[d].length ? layers[d][sib] : this.zeros[d]);
      pathIndices.push(i & 1);
      i >>= 1;
    }
    return { pathElements, pathIndices };
  }
}

// ---- SHA-256 log for the bulletin board ----

const hashPair = (a, b) => sha256('node|' + a + '|' + b);
const EMPTY = sha256('empty');

function boardLayers(leaves) {
  const layers = [leaves.length ? leaves.slice() : [EMPTY]];
  while (layers[layers.length - 1].length > 1) {
    const cur = layers[layers.length - 1];
    const next = [];
    for (let i = 0; i < cur.length; i += 2) next.push(hashPair(cur[i], i + 1 < cur.length ? cur[i + 1] : cur[i]));
    layers.push(next);
  }
  return layers;
}

export const boardRoot = (leaves) => boardLayers(leaves).at(-1)[0];

export function boardInclusionProof(leaves, index) {
  const layers = boardLayers(leaves);
  const proof = [];
  let i = index;
  for (let d = 0; d < layers.length - 1; d++) {
    const sib = i ^ 1;
    proof.push(sib < layers[d].length ? layers[d][sib] : layers[d][i]);
    i >>= 1;
  }
  return proof;
}

export function verifyBoardInclusion(leaf, index, proof, root) {
  let h = leaf;
  let i = index;
  for (const sib of proof) {
    h = i & 1 ? hashPair(sib, h) : hashPair(h, sib);
    i >>= 1;
  }
  return h === root;
}
