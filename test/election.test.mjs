// End-to-end booth-election tests with real Groth16 proofs (run `npm run setup` first).
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { attestAccounting } from "../src/accounting.mjs";
import { runDKG, partialDecrypt } from "../src/trustees.mjs";
import {
  createElection,
  BulletinBoard,
  runTally,
  ballotHash,
  boardDigest,
} from "../src/election.mjs";
import { boardRoot } from "../src/merkle.mjs";
import {
  createIdentity,
  prepareBallot,
  checkTrackingCode,
} from "../src/voter.mjs";
import { Precinct, printTokens, auditKiosk } from "../src/booth.mjs";
import { verifyElection } from "../src/verify.mjs";
import { validateRecords } from "../src/schema.mjs";

after(() => setImmediate(() => process.exit(0))); // snarkjs keeps worker threads alive

const clone = (x) => JSON.parse(JSON.stringify(x));
const resign = (b) => ({ ...b, digest: boardDigest(b) }); // a dishonest board re-signs its tampering
const failed = async (e, b, t) =>
  (await verifyElection(e, b, t)).checks
    .filter((c) => !c.ok)
    .map((c) => c.name);
const expectFailedCheck = async (name, e, b, t) => {
  const failures = await failed(e, b, t);
  assert.ok(
    failures.includes(name),
    `expected ${name} to fail; failed checks: ${failures.join(", ")}`,
  );
};

// ---- one honest booth election shared by the tests ----
const { candidates, treeDepth } = JSON.parse(
  readFileSync(
    process.env.ELECTION_CONFIG ??
      new URL("../config/election.json", import.meta.url),
  ),
);
const last = candidates.length - 1;
const choices = [0, last, last, 1];
const { trustees, transcript } = runDKG(3, 2);
const tokens = printTokens(6);
const observerKeys = ["observer-a", "observer-b"].map((id) => ({ id, ...generateKeyPairSync("ed25519") }));
const observers = ["P", "R"].flatMap((precinctId) => observerKeys.map(({ id, publicKey }) => ({ id: `${precinctId}-${id}`, precinctId, publicKey: publicKey.export({ type: "spki", format: "pem" }) })));
const signedPaper = (precinctId, deposited, electionId, checkIns = deposited) => {
  const record = { precinctId, deposited, checkIns, evidence: "simulated" };
  return { ...record, attestations: observerKeys.map(({ id, privateKey }) => attestAccounting(electionId, record, `${precinctId}-${id}`, privateKey)) };
};
const election = createElection({
  name: "test",
  candidates,
  treeDepth,
  dkgTranscript: transcript,
  commitments: tokens.map((t) => t.commitment),
  observers: observers.filter((o) => o.precinctId === "P"),
  verificationKey: JSON.parse(
    readFileSync(new URL("../build/verification_key.json", import.meta.url)),
  ),
});
const board = new BulletinBoard(election);
const precinct = new Precinct("P", election, tokens);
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
board.recordPaperAccounting(signedPaper('P', choices.length, election.electionId));
const boardJson = board.close();
const tally = runTally(election, boardJson, [trustees[0], trustees[2]]);

test("honest booth election tallies correctly and verifies", async () => {
  assert.equal(boardJson.schemaVersion, 2);
  assert.equal(boardJson.paperAccounting[0].deposited, 4);
  assert.deepEqual(
    tally.counts,
    candidates.map((_, i) => choices.filter((choice) => choice === i).length),
  );
  assert.deepEqual(await failed(election, boardJson, tally), []);
});

test("board schema rejects missing and malformed paper accounting", () => {
  const missing = clone(boardJson);
  delete missing.paperAccounting;
  assert.match(validateRecords(election, missing, tally).join('\n'), /board\.paperAccounting: is required/);
  const empty = clone(boardJson);
  empty.paperAccounting = [];
  assert.match(validateRecords(election, empty, tally).join('\n'), /one record for each precinct/);
  const oldVersion = clone(boardJson);
  oldVersion.schemaVersion = 1;
  assert.match(validateRecords(election, oldVersion, tally).join('\n'), /board\.schemaVersion: expected 2/);

  for (const record of [
    { precinctId: 'P', deposited: -1, evidence: 'simulated' },
    { precinctId: 'P', deposited: '4', evidence: 'simulated' },
    { precinctId: 'P', deposited: 4, evidence: 'booth' },
    { precinctId: 'P', deposited: 4 },
  ]) {
    const b = clone(boardJson);
    b.paperAccounting = [record];
    assert.match(validateRecords(election, b, tally).join('\n'), /board\.paperAccounting\[0\]/);
  }
  const unmatched = clone(boardJson);
  unmatched.paperAccounting[0].precinctId = 'other';
  assert.match(validateRecords(election, unmatched, tally).join('\n'), /one record for each precinct/);
  const duplicate = clone(boardJson);
  duplicate.paperAccounting.push(clone(duplicate.paperAccounting[0]));
  assert.match(validateRecords(election, duplicate, tally).join('\n'), /duplicate precinct ID/);
});

test("paper accounting is independently supplied and covered by the digest", async () => {
  const b = clone(boardJson);
  b.paperAccounting[0].deposited = 3;
  await expectFailedCheck('Bulletin board digest covers cast, spoiled, precinct and paper accounting records', election, b, tally);
  const signed = resign(b);
  await expectFailedCheck('Electronic casts match deposited paper count', election, signed, tally);
});

test("verifier reports malformed published records with paths", async () => {
  const e = clone(election);
  delete e.trustees.publicKey;
  assert.match((await failed(e, boardJson, tally)).join("\n"), /Record schema/);
  const messages = [];
  await verifyElection(e, boardJson, tally, (message) =>
    messages.push(message),
  );
  assert.match(
    messages.join("\n"),
    /election\.trustees\.publicKey: is required/,
  );

  const b = clone(boardJson);
  b.entries[0].proof.pi_a.pop();
  messages.length = 0;
  await verifyElection(election, b, tally, (message) => messages.push(message));
  assert.match(
    messages.join("\n"),
    /board\.entries\[0\]\.proof\.pi_a: needs at least 3 item/,
  );

  const t = clone(tally);
  t.schemaVersion = 2;
  messages.length = 0;
  await verifyElection(election, boardJson, t, (message) =>
    messages.push(message),
  );
  assert.match(messages.join("\n"), /tally\.schemaVersion: expected 1/);
});

test("voters find their cast tracking codes; spoiled codes show the choice", () => {
  for (const code of codes)
    assert.equal(
      checkTrackingCode(election, code, boardJson, board.lookup(code)).status,
      "cast",
    );
  assert.deepEqual(checkTrackingCode(election, spoiled.code, boardJson), {
    status: "spoiled",
    choice: 0,
  });
  assert.equal(
    checkTrackingCode(
      election,
      "DEAD-BEEF-0000-0000",
      boardJson,
      board.lookup("DEAD-BEEF-0000-0000"),
    ).status,
    "not found",
  );
  assert.equal(
    checkTrackingCode(election, codes[0], boardJson, board.lookup(codes[1]))
      .status,
    "not found",
  );
});

test("spoiled records cannot be linked to cast ballots", () => {
  for (const s of boardJson.spoiled)
    assert.deepEqual(Object.keys(s).sort(), ["c1", "c2", "rand", "vote"]);
});

test("poll book and booth stop double voting", async () => {
  assert.throws(() => precinct.checkIn("v1"), /already checked in/);
  const p = new Precinct("Q", election, tokens);
  const b = p.booth();
  const token = p.checkIn("x");
  await b.mark(token, 0);
  b.cast();
  await b.mark(token, 1);
  assert.throws(() => b.cast(), /token already used/);
});

test("audit kiosk catches a cheating booth device", async () => {
  const p = new Precinct("Q", election, tokens);
  const bad = p.booth({ cheat: true });
  await bad.mark(p.checkIn("x"), 1);
  assert.match(
    auditKiosk(election, bad.spoil().opening, 1),
    new RegExp(`recorded candidate ${(1 + 1) % candidates.length}, not 1`),
  );
  const good = p.booth();
  await good.mark(p.checkIn("y"), 1);
  assert.equal(auditKiosk(election, good.spoil().opening, 1), "ok");
});

test("board rejects a reused token", async () => {
  const b = new BulletinBoard(election);
  const { ballot } = await prepareBallot(election, tokens[0], 1);
  await b.submit(ballot);
  await assert.rejects(b.submit(ballot), /double vote/);
});

test("board rejects a ballot with altered ciphertext", async () => {
  const b = new BulletinBoard(election);
  const { ballot } = await prepareBallot(election, tokens[0], 1);
  await assert.rejects(
    b.submit({
      ...ballot,
      c2: [ballot.c2[1], ballot.c2[0], ...ballot.c2.slice(2)],
    }),
    /invalid ballot proof/,
  );
});

test("board rejects a forged token outside the voter tree", async () => {
  const b = new BulletinBoard(election);
  const outsider = createIdentity();
  const fake = createElection({
    ...election,
    treeDepth: election.voters.depth,
    dkgTranscript: transcript,
    commitments: [...election.voters.commitments, outsider.commitment],
  });
  await assert.rejects(
    b.submit((await prepareBallot(fake, outsider, 0)).ballot),
    /invalid ballot proof/,
  );
});

test("circuit rejects an overvote", async () => {
  const zeros = candidates.map(() => 0);
  await assert.rejects(
    prepareBallot(election, tokens[1], 0, { vote: [1, 1, ...zeros.slice(2)] }),
  );
});

test("circuit rejects blank and non-binary votes", async () => {
  const zeros = candidates.map(() => 0);
  for (const vote of [zeros, [2, ...zeros.slice(1)]]) {
    await assert.rejects(prepareBallot(election, tokens[1], 0, { vote }));
  }
});

test("prover rejects artifacts built for another tree depth", async () => {
  const wrongDepth = clone(election);
  wrongDepth.voters.depth += 1;
  await assert.rejects(
    prepareBallot(wrongDepth, tokens[0], 0),
    /circuit artifacts do not match election configuration/,
  );
});

test("verifier rejects published counts that differ from the decrypted aggregate", async () => {
  const t = clone(tally);
  t.counts = [...t.counts];
  t.counts[0] += 1;
  await expectFailedCheck(
    "Published counts match the decrypted aggregate",
    election,
    boardJson,
    t,
  );
});

test("verifier rejects a changed board entry without an updated root", async () => {
  const b = clone(boardJson);
  b.entries.pop();
  await expectFailedCheck(
    "Bulletin board root matches its entries",
    election,
    b,
    tally,
  );
});

test("verifier rejects a changed precinct check-in record without an updated digest", async () => {
  const b = clone(boardJson);
  b.precincts[0].checkIns = 99;
  await expectFailedCheck(
    "Bulletin board digest covers cast, spoiled, precinct and paper accounting records",
    election,
    b,
    tally,
  );
});

test("verifier rejects cast ballots exceeding precinct check-ins", async () => {
  // Insider stuffs a ballot using an unissued token: valid proof, but exceeds check-ins.
  let b = clone(boardJson);
  b.entries.push(
    { ...(await prepareBallot(election, precinct.stack[0], last)).ballot, precinctId: "P" },
  );
  b.root = boardRoot(b.entries.map(ballotHash));
  b = resign(b);
  await expectFailedCheck(
    "Cast ballots do not exceed check-ins",
    election,
    b,
    runTally(election, b, [trustees[0], trustees[1]]),
  );
});

test("independent paper count catches a stuffed ballot below check-in count", async () => {
  const rElection = { ...election, observers: observers.filter((o) => o.precinctId === "R") };
  const p = new Precinct("R", rElection, tokens);
  const device = p.booth();
  const honestBoard = new BulletinBoard(rElection);
  for (let i = 0; i < 5; i++) {
    const token = p.checkIn(`gap-v${i}`);
    if (i < 4) {
      await device.mark(token, choices[i]);
      device.cast();
    }
  }
  assert.deepEqual(await p.closePolls(honestBoard), []);
  honestBoard.recordPaperAccounting(signedPaper('R', 4, rElection.electionId, 5));

  let b = honestBoard.close();
  assert.equal(b.precincts[0].checkIns, 5);
  assert.equal(b.entries.length, 4);
  b.entries.push({ ...(await prepareBallot(rElection, p.stack[0], last)).ballot, precinctId: "R" });
  b.root = boardRoot(b.entries.map(ballotHash));
  b = resign(b);
  const stuffedTally = runTally(rElection, b, [trustees[0], trustees[1]]);
  await expectFailedCheck('Electronic casts match deposited paper count', rElection, b, stuffedTally);
});

test("verifier rejects a reused ballot nullifier", async () => {
  let b = clone(boardJson);
  b.entries.push(b.entries[0]);
  b.precincts[0].checkIns += 1;
  b.root = boardRoot(b.entries.map(ballotHash));
  b = resign(b);
  await expectFailedCheck(
    "No nullifier is used twice",
    election,
    b,
    runTally(election, b, [trustees[0], trustees[1]]),
  );
});

test("verifier rejects a spoiled ballot with a changed opening", async () => {
  let b = clone(boardJson);
  b.spoiled[0].vote = candidates.map((_, i) => Number(i === 1));
  b = resign(b);
  await expectFailedCheck(
    "Spoiled ballot openings are consistent",
    election,
    b,
    tally,
  );
});

test("verifier rejects decryption shares below the trustee threshold", async () => {
  const t = clone(tally);
  t.partials[0] = t.partials[0].slice(0, 1);
  await expectFailedCheck(
    "Trustee decryption proofs verify (threshold met)",
    election,
    boardJson,
    t,
  );
});

test("verifier rejects an invalid trustee decryption share", async () => {
  const t = clone(tally);
  t.partials[1][0] = partialDecrypt(
    { id: t.partials[1][0].trustee, share: 42n },
    [0n, 1n],
  );
  await expectFailedCheck(
    "Trustee decryption proofs verify (threshold met)",
    election,
    boardJson,
    t,
  );
});

test("verifier rejects a voter roll whose root no longer matches its commitments", async () => {
  const e = clone(election);
  e.voters.commitments.push("123");
  await expectFailedCheck(
    "Voter tree root matches published roll",
    e,
    boardJson,
    tally,
  );
});

test("equal electronic and signed paper counts pass for each precinct", async () => {
  const result = await verifyElection(election, boardJson, tally);
  assert.equal(result.ok, true);
  assert.equal(result.checks.find((c) => c.name === 'Electronic casts match deposited paper count').ok, true);
});

test("one missing electronic cast fails precinct reconciliation", async () => {
  let b = clone(boardJson);
  b.entries.pop();
  b.root = boardRoot(b.entries.map(ballotHash));
  b = resign(b);
  await expectFailedCheck('Electronic casts match deposited paper count', election, b, tally);
});

test("rewriting board digest cannot forge changed accounting", async () => {
  const b = resign({ ...clone(boardJson), paperAccounting: [{ ...clone(boardJson.paperAccounting[0]), deposited: 3 }] });
  await expectFailedCheck('Independent paper accounting attestations verify', election, b, tally);
});

test("an observer absent from election configuration cannot attest", async () => {
  const b = clone(boardJson);
  const stranger = generateKeyPairSync('ed25519');
  b.paperAccounting[0].attestations[0] = attestAccounting(election.electionId, b.paperAccounting[0], 'stranger', stranger.privateKey);
  await expectFailedCheck('Independent paper accounting attestations verify', election, resign(b), tally);
});

test("missing precinct accounting record fails", async () => {
  const b = resign({ ...clone(boardJson), paperAccounting: [] });
  assert.match((await failed(election, b, tally)).join('\n'), /Record schema/);
});

test("precinct mismatch identifies the failing precinct", async () => {
  const b = clone(boardJson);
  b.paperAccounting[0].deposited--;
  const result = await verifyElection(election, resign(b), tally);
  assert.match(result.checks.find((c) => c.name === 'Electronic casts match deposited paper count').detail, /precinct P:/);
});

test("omitting an entire configured precinct fails", async () => {
  const b = resign({ ...clone(boardJson), precincts: [], paperAccounting: [] });
  assert.match((await failed(election, b, tally)).join('\n'), /Record schema/);
});

test("equal election totals cannot hide opposite precinct discrepancies", async () => {
  const e = { ...election, observers };
  const b = clone(boardJson);
  b.precincts.push({ id: 'R', checkIns: 1 });
  b.paperAccounting = [
    signedPaper('P', 3, e.electionId),
    signedPaper('R', 1, e.electionId),
  ];
  const result = await verifyElection(e, resign(b), tally);
  const mismatches = result.checks.filter((c) => c.name === 'Electronic casts match deposited paper count' && !c.ok);
  assert.equal(mismatches.length, 2);
  assert.match(mismatches[0].detail, /precinct P:/);
  assert.match(mismatches[1].detail, /precinct R:/);
});

test("board cannot rewrite check-ins and digest without observer signatures", async () => {
  const b = clone(boardJson);
  b.precincts[0].checkIns = 9;
  await expectFailedCheck('Independent paper accounting attestations verify', election, resign(b), tally);
});
