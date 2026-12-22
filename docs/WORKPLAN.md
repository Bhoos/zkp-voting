# Work plan

This plan takes zkf-voting from the current laptop-scale prototype to a system that could run a real pilot election. It follows the gaps listed in [DESIGN.md §7](../DESIGN.md#7-from-prototype-to-production) and the "Limits of the prototype" in the [README](../README.md).

Each phase ends in something that can be demonstrated and verified with `npm run verify`. Phases 2–4 can partly overlap once Phase 1 is done.

## Status today (Phase 0: prototype) ✅

- Feldman DKG (5 trustees, threshold 3), exponential ElGamal on BabyJubJub, Chaum–Pedersen decryption proofs.
- Configurable Groth16 ballot circuit `Ballot(treeDepth, candidates.length)`: token membership, nullifier, one-hot vote, correct encryption.
- Single precinct with booth devices, cast-or-spoil, audit kiosk, tracking codes, shuffled board, homomorphic tally.
- Universal verifier covering all 10 checks in DESIGN §4.7.
- Tests: `test/crypto.test.mjs`, `test/election.test.mjs`; demo with a compromised booth.

## Phase 1: Engineering foundation

Goal: a codebase others can work on safely.

| # | Task | Done when |
|---|---|---|
| 1.1 | CI on GitHub Actions: install, cached trusted setup, `npm test`, `npm run demo && npm run verify` | Every PR runs green |
| 1.2 | Cache or publish dev setup artifacts (`build/`) so CI doesn't rerun the 3–4 min setup | CI under 5 minutes |
| 1.3 | Parameterize the circuit (candidates, tree depth) from election config instead of fixed `Ballot(10, 3)` | Done: demo runs with 2, 3 and 8 candidates |
| 1.4 | Versioned JSON schemas for `election.json`, `board.json`, `tally.json` | Done: verifier rejects malformed records with field paths |
| 1.5 | Negative test suite: tampered board, bad decryption share, overvote, forged token, extra ballots | Each attack has a test that fails verification |
| 1.6 | Add a license and contribution guide | Done: `LICENSE` and `CONTRIBUTING.md` |

## Phase 2: Cryptographic hardening

Goal: remove the "not secure for a real election" caveats.

| # | Task | Done when |
|---|---|---|
| 2.1 | Replace Feldman VSS with Pedersen DKG: complaint rounds, proofs of knowledge, disqualification | A cheating trustee is detected and excluded in tests |
| 2.2 | Multi-party Groth16 phase-2 ceremony tooling (or move to PLONK/Halo2 with a universal setup) | Documented ceremony with ≥ 3 independent contributors; transcript verifiable |
| 2.3 | Distributed token generation, or complete the token secret with randomness generated in the booth | No single party knows all token secrets |
| 2.4 | Independent cryptographic review of the circuit (under-constrained signals, field overflows) | Review report with all findings closed |
| 2.5 | Constant-time / side-channel review of booth-side code paths | Findings documented and addressed |

## Phase 3: Scale

Goal: many precincts and a realistic electorate.

| # | Task | Done when |
|---|---|---|
| 3.1 | Tree depth 24+ (16M tokens); benchmark proving time on target booth hardware | Proof under ~10 s on booth hardware |
| 3.2 | Multi-precinct elections: per-precinct check-in counts and reconciliation | Demo with 50 precincts |
| 3.3 | Recursive SNARK aggregation so auditors verify one proof instead of one per ballot | Verification of 1M ballots in minutes |
| 3.4 | Faster discrete-log recovery for large totals (baby-step giant-step) | Tally of 10M votes per candidate in seconds |
| 3.5 | Load test end to end | Report with throughput and bottlenecks |

## Phase 4: Real-world components

Goal: separate the single process into the actual deployed pieces.

| # | Task | Done when |
|---|---|---|
| 4.1 | Bulletin board as a replicated append-only transparency log with observer-signed digests | Two observers co-sign; a fork is detected |
| 4.2 | Booth device app (offline, kiosk mode, printer integration) | Runs on target hardware |
| 4.3 | Audit kiosk as an independent implementation (different language/team) | Kiosk passes shared test vectors |
| 4.4 | Voter lookup site: tracking-code search with inclusion proofs, spoiled-ballot view | Public site against a test election |
| 4.5 | Trustee tooling: key ceremony, partial decryption, offline/air-gapped workflow | Trustees run a mock ceremony unaided |
| 4.6 | Poll book and token issuance workflow for poll workers | Usability test with poll workers |
| 4.7 | Paper ballot printing and risk-limiting audit tooling | RLA run on a mock election |

## Phase 5: Pilot

Goal: a full mock election with real people.

| # | Task | Done when |
|---|---|---|
| 5.1 | Mock election (e.g. internal company vote) on real hardware | Election run, verified by an outside party |
| 5.2 | Usability study of cast-or-spoil and tracking-code lookup | Spoil and lookup rates measured; UX issues fixed |
| 5.3 | External security audit and public bug bounty | Audit report published |
| 5.4 | Operations runbook: setup, election day, incidents, recovery | Runbook reviewed by poll workers and trustees |

## Open questions

- Groth16 with a ceremony vs. a universal/transparent system (PLONK, Halo2): trade-off between proof size, prover time on booth hardware, and setup trust.
- How to encourage enough spoiling to make device cheating detectable in practice.
- Accessibility: audio ballots and assisted voting without weakening receipt-freeness.
- Legal and certification requirements in the target jurisdiction.
