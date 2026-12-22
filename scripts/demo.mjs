// End-to-end booth election demo. Writes the public records to out/ and verifies them.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { generateKeyPairSync } from 'node:crypto';
import { attestAccounting } from '../src/accounting.mjs';
import { runDKG } from '../src/trustees.mjs';
import { createElection, BulletinBoard, runTally } from '../src/election.mjs';
import { prepareBallot, createIdentity, checkTrackingCode } from '../src/voter.mjs';
import { Precinct, printTokens, auditKiosk } from '../src/booth.mjs';
import { verifyElection } from '../src/verify.mjs';

const step = (s) => console.log(`\n=== ${s} ===`);
const config = JSON.parse(readFileSync(process.env.ELECTION_CONFIG ?? new URL('../config/election.json', import.meta.url)));
const { candidates, treeDepth } = config;
const choices = [0, 1, 0, 2, 0, 1, 0, 2, 1, 0].map((c, i) =>
  candidates.length > 3 && i === 9 ? candidates.length - 1 : c % candidates.length);

step('1. Trustees run distributed key generation (t=3 of n=5)');
const { trustees, transcript } = runDKG(5, 3);

step('2. Authority prints 12 sealed ballot tokens; their commitments are published');
const tokens = printTokens(12);
const observerKeys = ['observer-a', 'observer-b'].map((id) => ({ id, ...generateKeyPairSync('ed25519') }));
const election = createElection({
  name: 'booth-demo-2026',
  candidates,
  treeDepth,
  dkgTranscript: transcript,
  observers: observerKeys.map(({ id, publicKey }) => ({ id, precinctId: 'P-01', publicKey: publicKey.export({ type: 'spki', format: 'pem' }) })),
  commitments: tokens.map((t) => t.commitment),
  verificationKey: JSON.parse(readFileSync(new URL('../build/verification_key.json', import.meta.url))),
});
const board = new BulletinBoard(election);
const precinct = new Precinct('P-01', election, tokens);
const boothA = precinct.booth();
const boothB = precinct.booth({ cheat: true }); // compromised machine

step('3. Polls open');
const codes = [];
let spoiledCode;
for (const [i, choice] of choices.entries()) {
  const token = precinct.checkIn(`voter-${i}`);
  let booth = i === 3 ? boothB : boothA;

  if (i === 0 || i === 3) {
    // This voter chooses to spoil the first ballot and check it at the audit kiosk.
    await booth.mark(token, choice);
    const { code, opening } = booth.spoil();
    const verdict = auditKiosk(election, opening, choice);
    console.log(`voter ${i}: spoiled ${code} on booth ${booth === boothB ? 'B' : 'A'}, kiosk says: ${verdict}`);
    if (i === 0) spoiledCode = code;
    if (verdict !== 'ok') {
      console.log('         → booth B taken out of service; voter re-marks on booth A');
      booth = boothA;
    }
  }

  await booth.mark(token, choice);
  codes.push(booth.cast());
  console.log(`voter ${i}: cast, tracking code ${codes[i]}`);
}

step('4. Attacks');
try {
  precinct.checkIn('voter-1');
} catch (e) {
  console.log(`Voter 1 checks in twice: ${e.message} ✓`);
}
{
  // Insider replays an issued token, forges an outsider token, and tries an overvote.
  const insider = precinct.booth();
  const used = tokens.find((t) => !precinct.stack.includes(t));
  await insider.mark(used, 2 % candidates.length);
  try {
    insider.cast();
  } catch (e) {
    console.log(`Insider replays a voter's token: ${e.message} ✓`);
  }
  const outsider = createIdentity();
  const fake = createElection({ ...election, treeDepth, dkgTranscript: transcript, commitments: [...election.voters.commitments, outsider.commitment] });
  precinct.castBox.push((await prepareBallot(fake, outsider, 2 % candidates.length)).ballot);
  try {
    await prepareBallot(election, precinct.stack[0], 0, { vote: candidates.map((_, i) => i < 2 ? 1 : 0) });
  } catch {
    console.log('Overvote: no valid proof can be produced ✓');
  }
}

step('5. Polls close: ballots shuffled and posted');
for (const r of await precinct.closePolls(board)) console.log(`Rejected ${r.code}: ${r.reason} ✓`);
// Simulated independent input from a paper custodian, not the booth's cast box.
const paperRecord = { precinctId: 'P-01', deposited: choices.length, checkIns: choices.length, evidence: 'simulated' };
board.recordPaperAccounting({ ...paperRecord, attestations: observerKeys.map(({ id, privateKey }) => attestAccounting(election.electionId, paperRecord, id, privateKey)) });
const boardJson = board.close();
console.log(`${boardJson.entries.length} ballots, ${boardJson.spoiled.length} spoiled, digest ${boardJson.digest.slice(0, 16)}…`);

step('6. At home: voters look up their tracking codes');
const found = codes.filter((c) => checkTrackingCode(election, c, boardJson, board.lookup(c)).status === 'cast');
console.log(`${found.length}/${codes.length} cast ballots found on the board`);
const sp = checkTrackingCode(election, spoiledCode, boardJson);
console.log(`Voter 0's spoiled ballot ${spoiledCode}: ${sp.status}, showed ${candidates[sp.choice]} (they chose ${candidates[choices[0]]})`);

step('7. Tally: trustees 1, 3, 5 decrypt only the aggregate');
const tally = runTally(election, boardJson, [trustees[0], trustees[2], trustees[4]]);
console.log('Results:', tally.results);

mkdirSync('out', { recursive: true });
writeFileSync('out/election.json', JSON.stringify(election, null, 2));
writeFileSync('out/board.json', JSON.stringify(boardJson, null, 2));
writeFileSync('out/tally.json', JSON.stringify(tally, null, 2));
console.log('Public records written to out/');

step('8. Universal verification (public data only)');
const res = await verifyElection(election, boardJson, tally, console.log);
console.log(res.ok ? '\nElection VERIFIED' : '\nElection verification FAILED');
process.exit(res.ok ? 0 : 1);
