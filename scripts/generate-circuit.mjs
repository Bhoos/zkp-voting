import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const configFile = process.argv[2] ?? 'config/election.json';
const config = JSON.parse(readFileSync(configFile, 'utf8'));
const { candidates, treeDepth } = config;
if (!Array.isArray(candidates) || candidates.length < 2 || !candidates.every((c) => typeof c === 'string' && c.length)) {
  throw new Error('config must contain at least two named candidates');
}
if (new Set(candidates).size !== candidates.length) throw new Error('candidate names must be unique');
if (!Number.isInteger(treeDepth) || treeDepth < 1 || treeDepth > 30) throw new Error('treeDepth must be an integer from 1 to 30');
const build = fileURLToPath(new URL('../build/', import.meta.url));
mkdirSync(build, { recursive: true });
writeFileSync(build + 'ballot.circom', `pragma circom 2.1.6;\ninclude "../circuits/ballot.circom";\ncomponent main { public [root, electionId, pk, nullifier, c1, c2] } = Ballot(${treeDepth}, ${candidates.length});\n`);
writeFileSync(build + 'circuit-config.json', JSON.stringify({ treeDepth, nCandidates: candidates.length }, null, 2));
console.log(`Generated Ballot(${treeDepth}, ${candidates.length}) from ${configFile}`);
