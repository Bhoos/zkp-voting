#!/usr/bin/env bash
# Compiles the ballot circuit and runs a LOCAL, single-party Groth16 setup.
# This is for development only: production needs a multi-party ceremony
# (or a proof system with a universal/transparent setup).
set -euo pipefail
cd "$(dirname "$0")/.."
node scripts/generate-circuit.mjs "${ELECTION_CONFIG:-config/election.json}"
SNARKJS="npx snarkjs"

echo "==> Compiling circuit"
node scripts/compile-circuit.cjs
POT_POWER="$(node scripts/ptau-power.mjs)"
POT_FINAL="build/pot${POT_POWER}_final.ptau"

if [ ! -f "$POT_FINAL" ]; then
  echo "==> Powers of tau (phase 1, 2^${POT_POWER})"
  $SNARKJS powersoftau new bn128 "$POT_POWER" "build/pot${POT_POWER}_0.ptau"
  $SNARKJS powersoftau contribute "build/pot${POT_POWER}_0.ptau" "build/pot${POT_POWER}_1.ptau" \
    --name="dev" -e="$(head -c 32 /dev/urandom | xxd -p -c 64)"
  $SNARKJS powersoftau prepare phase2 "build/pot${POT_POWER}_1.ptau" "$POT_FINAL"
  rm -f "build/pot${POT_POWER}_0.ptau" "build/pot${POT_POWER}_1.ptau"
fi

echo "==> Circuit-specific setup (phase 2)"
$SNARKJS groth16 setup build/ballot.r1cs "$POT_FINAL" build/ballot_0.zkey
$SNARKJS zkey contribute build/ballot_0.zkey build/ballot.zkey \
  --name="dev" -e="$(head -c 32 /dev/urandom | xxd -p -c 64)"
$SNARKJS zkey export verificationkey build/ballot.zkey build/verification_key.json
rm -f build/ballot_0.zkey
echo "==> Done: build/ballot.zkey, build/verification_key.json"
