# zkf-voting

A prototype of a verifiable, private **booth voting** system built on zero-knowledge proofs:

- **Anyone** can verify the tally from public data (`npm run verify`).
- **Only the voter** can confirm their ballot was recorded (tracking code) and that the booth device encrypts honestly (cast-or-spoil).
- **Nobody** can prove how a ballot was cast: the tracking code hides the vote, and the randomness never leaves the booth.

See [DESIGN.md](DESIGN.md) for the full protocol, threat model and path to production, and [docs/WORKPLAN.md](docs/WORKPLAN.md) for the phased plan to get there.

See [CONTRIBUTING.md](CONTRIBUTING.md) to help improve the project. The code is
available under the [ISC license](LICENSE).

## How it works

| Step | What happens | Code |
|---|---|---|
| Key generation | 5 trustees run a Feldman DKG; any 3 can decrypt | [src/trustees.mjs](src/trustees.mjs) |
| Tokens | Authority prints anonymous sealed tokens; commitments form a public Merkle tree | [src/booth.mjs](src/booth.mjs), [src/merkle.mjs](src/merkle.mjs) |
| Check-in | Poll book marks the voter; a random token is handed out | `Precinct.checkIn` |
| Booth | Vote encrypted with exponential ElGamal and proven with Groth16; tracking code printed; voter casts or spoils | [circuits/ballot.circom](circuits/ballot.circom), `BoothDevice` |
| Audit kiosk | Checks a spoiled ballot's opening against the voter's choice | `auditKiosk` |
| Polls close | Ballots shuffled and posted; board rejects bad proofs and reused tokens | `Precinct.closePolls`, [src/election.mjs](src/election.mjs) |
| At home | Voter looks up tracking codes | `checkTrackingCode` in [src/voter.mjs](src/voter.mjs) |
| Tally | Homomorphic sum; trustees decrypt only the totals, with Chaum–Pedersen proofs | `runTally` |
| Verification | Rebuilds every step from public data | [src/verify.mjs](src/verify.mjs) |

## Run it

Requires Node 20+. The setup step runs a local, single-party trusted setup for development (about 3–4 minutes).

Set `candidates` and `treeDepth` in `config/election.json` before setup. The tree holds up to `2 ** treeDepth` voter tokens. Run `npm run setup` again after changing either value; the circuit and keys depend on them. To use another config file, set `ELECTION_CONFIG` for setup, demo, and tests.

```bash
npm install
```

```bash
npm run setup
```

```bash
npm run demo
```

```bash
npm run verify
```

```bash
npm test
```

`npm run demo` runs one precinct with 10 voters and two booths, one of which is compromised. It shows the audit kiosk catching the bad booth, and the system refusing a double check-in, a replayed token, a forged token and an overvote. Then it posts the board, has voters check their codes, tallies, and verifies. Public records go to `out/`.

The election and tally records use schema version 1; the board uses version 2. Every electronic cast has a precinct ID. The verifier compares each precinct's electronic cast count with its deposited paper count, and separately checks the check-in bound. Two distinct, election-configured observers must sign each precinct's accounting record. The demo generates temporary observer keys and signs **simulated** paper counts; its signatures demonstrate the protocol, not physical independence. Regenerate older records with `npm run demo` before verifying them.

See [paper custody and audit procedures](docs/PAPER_CAST_AND_RECONCILIATION.md) for the operational steps needed before this reconciliation has evidentiary value.

## Limits of the prototype

- Circuit parameters are chosen at setup time; changing the candidate count or tree depth requires a new Groth16 setup.
- Groth16 setup is local and single-party: **not secure for a real election**.
- One authority generates all tokens. Simulated paper counts detect a count mismatch, but cannot establish that physical ballots exist or that their choices match the electronic tally.
- No physical paper trail or risk-limiting audit yet.
- Auditors verify each ballot proof individually rather than one recursive proof.
- Everything runs in one process.
