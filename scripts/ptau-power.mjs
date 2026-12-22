import { execFileSync } from 'node:child_process';

const info = execFileSync('node_modules/.bin/snarkjs', ['r1cs', 'info', 'build/ballot.r1cs'], { encoding: 'utf8' });
const constraints = Number(info.match(/# of Constraints:\s*(\d+)/)?.[1]);
if (!Number.isSafeInteger(constraints) || constraints < 1) throw new Error('could not read circuit constraint count');
console.log(Math.max(15, Math.ceil(Math.log2(constraints))));
