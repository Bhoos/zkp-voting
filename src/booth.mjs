// In-person booth voting: precinct poll book, anonymous ballot tokens,
// and the ballot-marking device with the cast-or-spoil (Benaloh) choice.
import { randomInt } from 'node:crypto';
import { createIdentity, prepareBallot, openingMatches } from './voter.mjs';
import { trackingCode } from './election.mjs';

/**
 * The authority prints sealed ballot tokens, the digital analogue of blank
 * paper ballots: each holds a credential whose commitment is in the public
 * token tree, and none is tied to a person.
 */
export const printTokens = (n) => Array.from({ length: n }, () => createIdentity());

export function shuffle(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

export class Precinct {
  constructor(id, election, tokens) {
    this.id = id;
    this.election = election;
    this.stack = shuffle(tokens.slice());
    this.pollBook = new Set(); // who checked in, never which token they got
    this.castBox = []; // ballots held until polls close (no timing link)
    this.usedTokens = new Set(); // nullifiers consumed in real time at cast
    this.spoiledBox = [];
  }

  /** Poll worker checks ID, marks the poll book, hands over a random sealed token. */
  checkIn(voterId) {
    if (this.pollBook.has(voterId)) throw new Error(`${voterId} already checked in`);
    if (!this.stack.length) throw new Error('out of tokens');
    this.pollBook.add(voterId);
    return this.stack.pop();
  }

  booth(options) {
    return new BoothDevice(this, options);
  }

  /**
   * Polls close: cast and spoiled ballots are shuffled and published together,
   * so board order and timing reveal nothing about who voted when.
   */
  async closePolls(board) {
    const rejected = [];
    for (const b of shuffle(this.castBox)) {
      try {
        await board.submit({ ...b, precinctId: this.id });
      } catch (e) {
        rejected.push({ code: trackingCode(b), reason: e.message });
      }
    }
    for (const s of shuffle(this.spoiledBox)) board.publishSpoiled(s);
    board.recordPrecinct({ id: this.id, checkIns: this.pollBook.size });
    this.castBox = [];
    this.spoiledBox = [];
    return rejected;
  }
}

/**
 * The ballot-marking device in the booth. It encrypts and proves the ballot,
 * prints the tracking code first (a commitment), then asks: cast or spoil?
 * `cheat: true` simulates malware that silently shifts the vote.
 */
export class BoothDevice {
  constructor(precinct, { cheat = false } = {}) {
    this.precinct = precinct;
    this.cheat = cheat;
  }

  async mark(token, choice) {
    const recorded = this.cheat ? (choice + 1) % this.precinct.election.candidates.length : choice;
    this.session = await prepareBallot(this.precinct.election, token, recorded);
    return trackingCode(this.session.ballot);
  }

  /**
   * Spoil: the device reveals vote and randomness. The voter gets the opening
   * on paper (to check at an independent kiosk or at home) and it is published
   * at close. Nullifier and proof are withheld so it can't be linked to the
   * ballot the voter later casts.
   */
  spoil() {
    const { ballot, audit } = this.take();
    const opening = { c1: ballot.c1, c2: ballot.c2, vote: audit.vote, rand: audit.rand };
    this.precinct.spoiledBox.push(opening);
    return { code: trackingCode(ballot), opening };
  }

  /**
   * Cast: the token is consumed on the spot, the ballot goes in the box, and
   * the randomness is destroyed. Consuming the token now (not at close, after
   * shuffling) means a copied token can't race the voter: whoever uses it
   * second is refused in the booth, and a voter refused this way raises an alarm.
   */
  cast() {
    const { ballot } = this.take();
    if (this.precinct.usedTokens.has(ballot.nullifier)) throw new Error('token already used, alert poll worker');
    this.precinct.usedTokens.add(ballot.nullifier);
    this.precinct.castBox.push(ballot);
    return trackingCode(ballot);
  }

  take() {
    if (!this.session) throw new Error('no ballot in progress');
    const s = this.session;
    this.session = null;
    return s;
  }
}

/**
 * Independent audit kiosk (different vendor/software from the booth device):
 * checks a spoiled ballot's opening against its ciphertexts and the voter's intent.
 */
export function auditKiosk(election, opening, intendedChoice) {
  if (!openingMatches(election, opening, opening)) return 'opening does not match ciphertexts';
  const recorded = opening.vote.indexOf(1);
  return recorded === intendedChoice ? 'ok' : `device recorded candidate ${recorded}, not ${intendedChoice}`;
}
