// Credentials, ballot preparation (encrypt + ZK proof), spoiled-ballot
// openings, and the voter's at-home tracking-code check.
import * as snarkjs from 'snarkjs';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import { poseidon, randomScalar, encrypt, ptToJson, ptFromJson, eq, P } from './crypto.mjs';
import { PoseidonTree, verifyBoardInclusion } from './merkle.mjs';
import { trackingCode, ballotHash, boardDigest } from './election.mjs';

const BUILD = fileURLToPath(new URL('../build/', import.meta.url));
export const WASM = BUILD + 'ballot_js/ballot.wasm';
export const ZKEY = BUILD + 'ballot.zkey';

/** Generated on the voter's device; only `commitment` ever leaves it. */
export function createIdentity() {
  const secret = randomScalar(P);
  const trapdoor = randomScalar(P);
  return { secret, trapdoor, commitment: poseidon([secret, trapdoor]) };
}

/**
 * Encrypts `choice` (candidate index) and proves the ballot is valid.
 * Returns the public ballot and the audit data (vote + randomness).
 * The device must discard the audit data once the ballot is cast.
 *
 * `override` lets tests simulate a cheating device or an invalid vote.
 */
export async function prepareBallot(election, identity, choice, override = {}) {
  const built = JSON.parse(readFileSync(BUILD + 'circuit-config.json', 'utf8'));
  if (built.treeDepth !== election.voters.depth || built.nCandidates !== election.candidates.length) {
    throw new Error('circuit artifacts do not match election configuration; run npm run setup');
  }
  const tree = new PoseidonTree(election.voters.depth, election.voters.commitments);
  const leafIndex = tree.leaves.findIndex((l) => l === identity.commitment);
  if (leafIndex < 0) throw new Error('voter not registered');
  const { pathElements, pathIndices } = tree.path(leafIndex);

  const pk = ptFromJson(election.trustees.publicKey);
  const vote = override.vote ?? Array.from({ length: election.candidates.length }, (_, i) => (i === choice ? 1 : 0));
  const rand = vote.map(() => randomScalar());
  const cts = vote.map((v, i) => encrypt(pk, v, rand[i]));
  const nullifier = poseidon([identity.secret, BigInt(election.electionId)]);

  const input = {
    root: election.voters.root,
    electionId: election.electionId,
    pk: election.trustees.publicKey,
    nullifier: nullifier.toString(),
    c1: cts.map((c) => ptToJson(c.c1)),
    c2: cts.map((c) => ptToJson(c.c2)),
    secret: identity.secret.toString(),
    trapdoor: identity.trapdoor.toString(),
    pathElements: pathElements.map(String),
    pathIndices,
    vote,
    rand: rand.map(String),
  };
  const { proof } = await snarkjs.groth16.fullProve(input, WASM, ZKEY);

  return {
    ballot: { nullifier: input.nullifier, c1: input.c1, c2: input.c2, proof },
    audit: { vote, rand: rand.map(String) },
  };
}

/** True if (vote, rand) is the exact opening of the ballot's ciphertexts. */
export function openingMatches(election, ballot, audit) {
  const pk = ptFromJson(election.trustees.publicKey);
  return audit.vote.length === election.candidates.length && audit.vote.every((v, i) => {
    const ct = encrypt(pk, v, BigInt(audit.rand[i]));
    return eq(ct.c1, ptFromJson(ballot.c1[i])) && eq(ct.c2, ptFromJson(ballot.c2[i]));
  });
}

/**
 * At home, the voter checks the tracking code printed in the booth.
 * Cast ballot: it is on the board, with a valid inclusion proof. The code
 * reveals nothing about the vote, so it is not a receipt for a buyer.
 * Spoiled ballot: the board shows its decrypted choice, so the voter can
 * confirm the booth device encrypted what they selected.
 */
export function checkTrackingCode(election, code, boardJson, lookup) {
  const spoiled = boardJson.spoiled.find((s) => trackingCode(s) === code);
  if (spoiled) {
    if (!openingMatches(election, spoiled, spoiled)) return { status: 'invalid spoiled record' };
    return { status: 'spoiled', choice: spoiled.vote.indexOf(1) };
  }
  if (!lookup) return { status: 'not found' };
  const entry = boardJson.entries[lookup.index];
  const ok = entry && trackingCode(entry) === code
    && verifyBoardInclusion(ballotHash(entry), lookup.index, lookup.proof, boardJson.root)
    && boardDigest(boardJson) === boardJson.digest;
  return { status: ok ? 'cast' : 'not found' };
}
