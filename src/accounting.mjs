// Precinct paper accounting signatures. Private keys stay with independent observers.
import { sign, verify } from 'node:crypto';

export function accountingMessage(electionId, { precinctId, deposited, checkIns, evidence }) {
  return Buffer.from(JSON.stringify(['zkf-paper-accounting-v1', electionId, precinctId, deposited, checkIns, evidence]));
}

export function attestAccounting(electionId, record, observerId, privateKey) {
  return { observerId, signature: sign(null, accountingMessage(electionId, record), privateKey).toString('base64') };
}

export function verifyAccounting(election, record) {
  const configured = new Map(election.observers.filter((o) => o.precinctId === record.precinctId).map((o) => [o.id, o.publicKey]));
  const seen = new Set();
  const errors = [];
  for (const attestation of record.attestations) {
    const key = configured.get(attestation.observerId);
    if (!key) errors.push(`unconfigured observer ${attestation.observerId}`);
    else if (seen.has(attestation.observerId)) errors.push(`duplicate observer ${attestation.observerId}`);
    else {
      try {
        if (!verify(null, accountingMessage(election.electionId, record), key, Buffer.from(attestation.signature, 'base64'))) errors.push(`invalid signature from ${attestation.observerId}`);
      } catch { errors.push(`invalid signature from ${attestation.observerId}`); }
    }
    seen.add(attestation.observerId);
  }
  if (seen.size < 2) errors.push('fewer than two distinct observers');
  return errors;
}
