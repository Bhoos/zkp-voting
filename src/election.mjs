// Election data model, bulletin board, and tallying.
import * as snarkjs from 'snarkjs';
import {
  P, sha256, ptToJson, ptFromJson, addCiphertexts, ZERO_CIPHERTEXT, smallDiscreteLog,
} from './crypto.mjs';
import { PoseidonTree, boardRoot, boardInclusionProof } from './merkle.mjs';
import { partialDecrypt, combine } from './trustees.mjs';

export function electionIdFor(name) {
  return BigInt('0x' + sha256('election|' + name)) % P;
}

/**
 * Builds the public election record once registration has closed.
 * `commitments` is the full public list of registered voter commitments.
 */
export function createElection({ name, candidates, dkgTranscript, commitments, verificationKey, treeDepth, observers }) {
  if (!Array.isArray(candidates) || candidates.length < 2) throw new Error('at least two candidates required');
  if (!Number.isInteger(treeDepth) || treeDepth < 1 || treeDepth > 30) throw new Error('invalid tree depth');
  if (verificationKey.nPublic !== 5 + 4 * candidates.length) throw new Error('verification key does not match candidate count');
  if (!Array.isArray(observers) || observers.length < 2) throw new Error('at least two configured observers required');
  const tree = new PoseidonTree(treeDepth, commitments);
  return {
    schemaVersion: 1,
    name,
    electionId: electionIdFor(name).toString(),
    candidates,
    trustees: dkgTranscript,
    voters: {
      depth: treeDepth,
      commitments: commitments.map(String),
      root: tree.root().toString(),
    },
    verificationKey,
    observers,
  };
}

/** The ballot's public inputs, in the exact order the circuit declares them. */
export function publicSignals(election, ballot) {
  return [
    election.voters.root,
    election.electionId,
    ...election.trustees.publicKey,
    ballot.nullifier,
    ...ballot.c1.flat(),
    ...ballot.c2.flat(),
  ].map(String);
}

export function ballotHash(ballot) {
  return sha256(JSON.stringify({ nullifier: ballot.nullifier, c1: ballot.c1, c2: ballot.c2, proof: ballot.proof, precinctId: ballot.precinctId }));
}

export async function verifyBallotProof(election, ballot) {
  return snarkjs.groth16.verify(election.verificationKey, publicSignals(election, ballot), ballot.proof);
}

/**
 * Short human-readable code printed in the booth. It depends only on the
 * ciphertexts, so it can be recomputed from both cast and spoiled records.
 */
export function trackingCode(ballot) {
  const h = sha256('track|' + JSON.stringify({ c1: ballot.c1, c2: ballot.c2 }));
  return h.slice(0, 16).toUpperCase().match(/.{4}/g).join('-');
}

/** Digest over everything the board publishes. Observer signatures protect the accounting separately. */
export function boardDigest(boardJson) {
  return sha256(JSON.stringify({ schemaVersion: boardJson.schemaVersion, root: boardJson.root, spoiled: boardJson.spoiled, precincts: boardJson.precincts, paperAccounting: boardJson.paperAccounting }));
}

/**
 * Append-only bulletin board. Rejects invalid proofs and reused nullifiers.
 * Holds cast ballots, spoiled (audited) ballots, precinct check-ins, and
 * separately supplied paper accounting records.
 */
export class BulletinBoard {
  constructor(election) {
    this.election = election;
    this.entries = [];
    this.spoiled = [];
    this.precincts = [];
    this.paperAccounting = [];
    this.nullifiers = new Set();
  }

  async submit(ballot) {
    if (this.closed) throw new Error('board is closed');
    if (!(await verifyBallotProof(this.election, ballot))) throw new Error('rejected: invalid ballot proof');
    if (this.nullifiers.has(ballot.nullifier)) throw new Error('rejected: token already used (double vote)');
    this.nullifiers.add(ballot.nullifier);
    this.entries.push(ballot);
    return trackingCode(ballot);
  }

  publishSpoiled(record) {
    if (this.closed) throw new Error('board is closed');
    this.spoiled.push(record);
  }

  recordPrecinct(p) {
    if (this.closed) throw new Error('board is closed');
    this.precincts.push(p);
  }

  recordPaperAccounting(record) {
    if (this.closed) throw new Error('board is closed');
    this.paperAccounting.push(record);
  }

  close() {
    this.closed = true;
    return this.toJSON();
  }

  hashes() {
    return this.entries.map(ballotHash);
  }

  /** Served to a voter looking up their tracking code. */
  lookup(code) {
    const index = this.entries.findIndex((b) => trackingCode(b) === code);
    return index < 0 ? null : { index, proof: boardInclusionProof(this.hashes(), index) };
  }

  toJSON() {
    const json = { schemaVersion: 2, entries: this.entries, root: boardRoot(this.hashes()), spoiled: this.spoiled, precincts: this.precincts, paperAccounting: this.paperAccounting };
    return { ...json, digest: boardDigest(json) };
  }
}

/** Homomorphic sum of all ballots, per candidate. Anyone can recompute this. */
export function aggregate(entries, nCand) {
  const sums = Array.from({ length: nCand }, () => ZERO_CIPHERTEXT);
  for (const b of entries) {
    for (let i = 0; i < nCand; i++) {
      sums[i] = addCiphertexts(sums[i], { c1: ptFromJson(b.c1[i]), c2: ptFromJson(b.c2[i]) });
    }
  }
  return sums;
}

/** Decrypts only the aggregate, using the given (≥ t) trustees. */
export function runTally(election, boardJson, trustees) {
  if (trustees.length < election.trustees.t) throw new Error('not enough trustees');
  const sums = aggregate(boardJson.entries, election.candidates.length);
  const partials = sums.map(({ c1 }) => trustees.map((tr) => partialDecrypt(tr, c1)));
  const counts = sums.map(({ c2 }, i) => smallDiscreteLog(combine(c2, partials[i]), boardJson.entries.length));
  return {
    schemaVersion: 1,
    aggregate: sums.map(({ c1, c2 }) => ({ c1: ptToJson(c1), c2: ptToJson(c2) })),
    partials,
    counts,
    results: Object.fromEntries(election.candidates.map((c, i) => [c, counts[i]])),
  };
}

