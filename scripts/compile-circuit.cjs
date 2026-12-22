const fs = require('node:fs');
const { CircomRunner, bindings } = require('circom2');

const runner = new CircomRunner({
  args: ['build/ballot.circom', '--r1cs', '--wasm', '-o', 'build'],
  env: process.env,
  preopens: { '.': '.' },
  bindings: { ...bindings, fs, exit: (code) => { if (code) process.exit(code); } },
});
runner.execute(fs.readFileSync(require.resolve('circom2/circom.wasm')))
  .catch((err) => { console.error(err); process.exitCode = 1; });
