// End-to-end booth-election tests with real Groth16 proofs (run `npm run setup` first).
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runDKG, partialDecrypt } from '../src/trustees.mjs';
import { createElection, BulletinBoard, runTally, ballotHash, boardDigest } from '../src/election.mjs';
import { boardRoot } from '../src/merkle.mjs';
import { createIdentity, prepareBallot, checkTrackingCode } from '../src/voter.mjs';
import { Precinct, printTokens, auditKiosk } from '../src/booth.mjs';
import { verifyElection } from '../src/verify.mjs';

after(() => setImmediate(() => process.exit(0))); // snarkjs keeps worker threads alive

const clone = (x) => JSON.parse(JSON.stringify(x));
const resign = (b) => ({ ...b, digest: boardDigest(b) }); // a dishonest board re-signs its tampering
const failed = async (e, b, t) => (await verifyElection(e, b, t)).checks.filter((c) => !c.ok).map((c) => c.name);

// ---- one honest booth election shared by the tests ----
const { candidates, treeDepth } = JSON.parse(readFileSync(process.env.ELECTION_CONFIG ?? new URL('../config/election.json', import.meta.url)));
const last = candidates.length - 1;
const choices = [0, last, last, 1];
const { trustees, transcript } = runDKG(3, 2);
const tokens = printTokens(6);
const election = createElection({
  name: 'test',
  candidates,
  treeDepth,
  dkgTranscript: transcript,
  commitments: tokens.map((t) => t.commitment),
  verificationKey: JSON.parse(readFileSync(new URL('../build/verification_key.json', import.meta.url))),
});
const board = new BulletinBoard(election);
const precinct = new Precinct('P', election, tokens);
const booth = precinct.booth();
const codes = [];
let spoiled;
for (const [i, c] of choices.entries()) {
  const token = precinct.checkIn(`v${i}`);
  if (i === 0) {
    await booth.mark(token, c);
    spoiled = booth.spoil();
  }
  await booth.mark(token, c);
  codes.push(booth.cast());
}
assert.deepEqual(await precinct.closePolls(board), []);
const boardJson = board.close();
const tally = runTally(election, boardJson, [trustees[0], trustees[2]]);

test('honest booth election tallies correctly and verifies', async () => {
  assert.deepEqual(tally.counts, candidates.map((_, i) => choices.filter((choice) => choice === i).length));
  assert.deepEqual(await failed(election, boardJson, tally), []);
});

test('verifier reports malformed published records with paths', async () => {
  const e = clone(election);
  delete e.trustees.publicKey;
  assert.match((await failed(e, boardJson, tally)).join('\n'), /Record schema/);
  const messages = [];
  await verifyElection(e, boardJson, tally, (message) => messages.push(message));
  assert.match(messages.join('\n'), /election\.trustees\.publicKey: is required/);

  const b = clone(boardJson);
  b.entries[0].proof.pi_a.pop();
  messages.length = 0;
  await verifyElection(election, b, tally, (message) => messages.push(message));
  assert.match(messages.join('\n'), /board\.entries\[0\]\.proof\.pi_a: needs at least 3 item/);

  const t = clone(tally);
  t.schemaVersion = 2;
  messages.length = 0;
  await verifyElection(election, boardJson, t, (message) => messages.push(message));
  assert.match(messages.join('\n'), /tally\.schemaVersion: expected 1/);
});

test('voters find their cast tracking codes; spoiled codes show the choice', () => {
  for (const code of codes) assert.equal(checkTrackingCode(election, code, boardJson, board.lookup(code)).status, 'cast');
  assert.deepEqual(checkTrackingCode(election, spoiled.code, boardJson), { status: 'spoiled', choice: 0 });
  assert.equal(checkTrackingCode(election, 'DEAD-BEEF-0000-0000', boardJson, board.lookup('DEAD-BEEF-0000-0000')).status, 'not found');
  assert.equal(checkTrackingCode(election, codes[0], boardJson, board.lookup(codes[1])).status, 'not found');
});

test('spoiled records cannot be linked to cast ballots', () => {
  for (const s of boardJson.spoiled) assert.deepEqual(Object.keys(s).sort(), ['c1', 'c2', 'rand', 'vote']);
});

test('poll book and booth stop double voting', async () => {
  assert.throws(() => precinct.checkIn('v1'), /already checked in/);
  const p = new Precinct('Q', election, tokens);
  const b = p.booth();
  const token = p.checkIn('x');
  await b.mark(token, 0);
  b.cast();
  await b.mark(token, 1);
  assert.throws(() => b.cast(), /token already used/);
});

test('audit kiosk catches a cheating booth device', async () => {
  const p = new Precinct('Q', election, tokens);
  const bad = p.booth({ cheat: true });
  await bad.mark(p.checkIn('x'), 1);
  assert.match(auditKiosk(election, bad.spoil().opening, 1), new RegExp(`recorded candidate ${(1 + 1) % candidates.length}, not 1`));
  const good = p.booth();
  await good.mark(p.checkIn('y'), 1);
  assert.equal(auditKiosk(election, good.spoil().opening, 1), 'ok');
});

test('board rejects reused tokens, foreign trees and tampered ballots', async () => {
  const b = new BulletinBoard(election);
  const { ballot } = await prepareBallot(election, tokens[0], 1);
  await b.submit(ballot);
  await assert.rejects(b.submit(ballot), /double vote/);
  await assert.rejects(b.submit({ ...ballot, c2: [ballot.c2[1], ballot.c2[0], ...ballot.c2.slice(2)] }), /invalid ballot proof/);

  const outsider = createIdentity();
  const fake = createElection({ ...election, treeDepth: election.voters.depth, dkgTranscript: transcript, commitments: [...election.voters.commitments, outsider.commitment] });
  await assert.rejects(b.submit((await prepareBallot(fake, outsider, 0)).ballot), /invalid ballot proof/);
});

test('circuit refuses invalid votes', async () => {
  const zeros = candidates.map(() => 0);
  for (const vote of [[1, 1, ...zeros.slice(2)], zeros, [2, ...zeros.slice(1)]]) {
    await assert.rejects(prepareBallot(election, tokens[1], 0, { vote }));
  }
});

test('prover rejects artifacts built for another tree depth', async () => {
  const wrongDepth = clone(election);
  wrongDepth.voters.depth += 1;
  await assert.rejects(prepareBallot(wrongDepth, tokens[0], 0), /circuit artifacts do not match election configuration/);
});

test('verifier catches every kind of tampering', async () => {
  const expectFail = async (name, e, b, t) => assert.ok((await failed(e, b, t)).includes(name), name);

  let t = clone(tally);
  t.counts = [...t.counts];
  t.counts[0] += 1;
  await expectFail('Published counts match the decrypted aggregate', election, boardJson, t);

  let b = clone(boardJson);
  b.entries.pop();
  await expectFail('Bulletin board root matches its entries', election, b, tally);

  b = clone(boardJson);
  b.precincts[0].checkIns = 99;
  await expectFail('Bulletin board digest covers cast, spoiled and precinct records', election, b, tally);

  // Insider stuffs a ballot using an unissued token: valid proof, but exceeds check-ins.
  b = clone(boardJson);
  b.entries.push((await prepareBallot(election, precinct.stack[0], last)).ballot);
  b.root = boardRoot(b.entries.map(ballotHash));
  b = resign(b);
  await expectFail('Cast ballots do not exceed check-ins', election, b, runTally(election, b, [trustees[0], trustees[1]]));

  b = clone(boardJson);
  b.entries.push(b.entries[0]);
  b.precincts[0].checkIns += 1;
  b.root = boardRoot(b.entries.map(ballotHash));
  b = resign(b);
  await expectFail('No nullifier is used twice', election, b, runTally(election, b, [trustees[0], trustees[1]]));

  b = clone(boardJson);
  b.spoiled[0].vote = candidates.map((_, i) => Number(i === 1));
  b = resign(b);
  await expectFail('Spoiled ballot openings are consistent', election, b, tally);

  t = clone(tally);
  t.partials[0] = t.partials[0].slice(0, 1);
  await expectFail('Trustee decryption proofs verify (threshold met)', election, boardJson, t);

  t = clone(tally);
  t.partials[1][0] = partialDecrypt({ id: t.partials[1][0].trustee, share: 42n }, [0n, 1n]);
  await expectFail('Trustee decryption proofs verify (threshold met)', election, boardJson, t);

  const e = clone(election);
  e.voters.commitments.push('123');
  await expectFail('Voter tree root matches published roll', e, boardJson, tally);
});
