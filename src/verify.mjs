// Universal verifier: anyone can run this against the published election,
// board and tally records. It uses public data only.
import { G, IDENTITY, add, eq, mul, ptFromJson, onCurve, inSubgroup } from './crypto.mjs';
import { PoseidonTree, boardRoot } from './merkle.mjs';
import { verifyPartial, combine } from './trustees.mjs';
import { aggregate, ballotHash, boardDigest, verifyBallotProof } from './election.mjs';
import { openingMatches } from './voter.mjs';
import { validateRecords } from './schema.mjs';
import { verifyAccounting } from './accounting.mjs';

export async function verifyElection(election, board, tally, log = () => {}) {
  const checks = [];
  const check = (name, ok, detail = '') => {
    checks.push({ name, ok, detail });
    log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` (${detail})` : ''}`);
    return ok;
  };
  const schemaErrors = validateRecords(election, board, tally);
  if (schemaErrors.length) {
    for (const error of schemaErrors) check('Record schema', false, error);
    return { ok: false, checks };
  }
  const nCandidates = election.candidates.length;

  // 1. Election key comes from the trustees' public DKG transcript.
  const { trustees } = election;
  const pk = ptFromJson(trustees.publicKey);
  const pkFromCommitments = trustees.commitments.reduce((acc, c) => add(acc, ptFromJson(c[0])), IDENTITY);
  check('Election public key matches trustee commitments', eq(pk, pkFromCommitments) && inSubgroup(pk));

  // 2. Voter roll: the root is rebuilt from the published commitments.
  const tree = new PoseidonTree(election.voters.depth, election.voters.commitments);
  check('Voter tree root matches published roll', tree.root().toString() === election.voters.root,
    `${election.voters.commitments.length} registered`);

  // 3. Board integrity.
  const hashes = board.entries.map(ballotHash);
  check('Bulletin board root matches its entries', boardRoot(hashes) === board.root, `${hashes.length} ballots`);
  check('Bulletin board digest covers cast, spoiled, precinct and paper accounting records', boardDigest(board) === board.digest);

  // Reconciliation: no more ballots than people the poll workers checked in.
  const checkIns = board.precincts.reduce((n, p) => n + p.checkIns, 0);
  check('Cast ballots do not exceed check-ins', hashes.length <= checkIns,
    `${hashes.length} ballots, ${checkIns} check-ins`);
  for (const paper of board.paperAccounting) {
    const casts = board.entries.filter((ballot) => ballot.precinctId === paper.precinctId).length;
    check('Electronic casts match deposited paper count', casts === paper.deposited,
      `precinct ${paper.precinctId}: ${casts} electronic casts, ${paper.deposited} paper deposits`);
    const errors = verifyAccounting(election, paper);
    if (board.precincts.find((p) => p.id === paper.precinctId)?.checkIns !== paper.checkIns) errors.push('signed check-ins differ from precinct record');
    check('Independent paper accounting attestations verify', errors.length === 0,
      `precinct ${paper.precinctId}${errors.length ? `: ${errors.join('; ')}` : ''}`);
  }

  // Spoiled ballots: each published opening must match its ciphertexts and be a valid vote.
  const badSpoiled = board.spoiled.filter((s) =>
    !(s.vote.every((v) => v === 0 || v === 1) && s.vote.reduce((a, b) => a + b, 0) === 1 && openingMatches(election, s, s)));
  check('Spoiled ballot openings are consistent', badSpoiled.length === 0,
    badSpoiled.length ? `${badSpoiled.length} inconsistent` : `${board.spoiled.length} spoiled`);

  // 4. Every ballot: well-formed, valid ZK proof, unique nullifier.
  const seen = new Set();
  let badProofs = 0;
  let dupes = 0;
  let malformed = 0;
  for (const b of board.entries) {
    if (seen.has(b.nullifier)) dupes++;
    seen.add(b.nullifier);
    const pts = [...b.c1, ...b.c2].map(ptFromJson);
    if (b.c1.length !== nCandidates || b.c2.length !== nCandidates || !pts.every(onCurve)) malformed++;
    else if (!(await verifyBallotProof(election, b))) badProofs++;
  }
  check('All ballots are well-formed', malformed === 0, malformed ? `${malformed} malformed` : '');
  check('All ballot ZK proofs verify', badProofs === 0, badProofs ? `${badProofs} invalid` : '');
  check('No nullifier is used twice', dupes === 0, dupes ? `${dupes} duplicates` : '');

  // 5. Aggregate ciphertexts are the homomorphic sum of the board.
  const sums = aggregate(board.entries, nCandidates);
  const aggOk = sums.every((s, i) =>
    eq(s.c1, ptFromJson(tally.aggregate[i].c1)) && eq(s.c2, ptFromJson(tally.aggregate[i].c2)));
  check('Aggregate ciphertexts equal the sum of all ballots', aggOk);

  // 6. Partial decryptions: enough distinct trustees, each with a valid proof.
  let partialsOk = true;
  for (let i = 0; i < nCandidates; i++) {
    const ps = tally.partials[i];
    const ids = new Set(ps.map((p) => p.trustee));
    if (ids.size !== ps.length || ids.size < trustees.t) partialsOk = false;
    for (const p of ps) {
      if (p.trustee < 1 || p.trustee > trustees.n || !verifyPartial(trustees, sums[i].c1, p)) partialsOk = false;
    }
  }
  check('Trustee decryption proofs verify (threshold met)', partialsOk, `t=${trustees.t} of n=${trustees.n}`);

  // 7. Published counts are exactly what the aggregate decrypts to.
  let countsOk = partialsOk;
  if (partialsOk) {
    for (let i = 0; i < nCandidates; i++) {
      const M = combine(sums[i].c2, tally.partials[i]);
      countsOk &&= eq(M, mul(G, BigInt(tally.counts[i])));
    }
  }
  check('Published counts match the decrypted aggregate', countsOk,
    election.candidates.map((c, i) => `${c}=${tally.counts[i]}`).join(', '));
  check('Counts sum to the number of ballots',
    tally.counts.reduce((a, b) => a + b, 0) === board.entries.length);
  check('Published results match candidate counts',
    election.candidates.every((name, i) => tally.results[name] === tally.counts[i]));

  return { ok: checks.every((c) => c.ok), checks };
}
