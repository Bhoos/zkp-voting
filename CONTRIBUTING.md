# Contributing to zkf-voting

Thanks for helping improve this prototype. Start with the [README](README.md)
for an overview, [DESIGN.md](DESIGN.md) for the protocol and threat model, and
the [work plan](docs/WORKPLAN.md) for planned work. The current setup is for
development only; it is not suitable for a real election.

## Set up locally

Use Node.js 20 or newer. From the repository root, run:

```sh
npm ci
npm run setup
npm test
npm run demo
npm run verify
```

`npm run setup` generates local development proving artifacts in `build/` and
can take a few minutes. `npm run demo` writes public records to `out/`; both
directories are ignored by Git. The election configuration is in
`config/election.json`. If you change its candidate count or tree depth, run
`npm run setup` again before testing. You can use another configuration file
by setting `ELECTION_CONFIG` for setup, demo, and tests.

## Propose a change

1. Open an issue or discuss substantial protocol changes before implementing
   them. Describe the security assumptions and how the change affects the
   threat model.
2. Keep pull requests focused. Explain the behavior changed, the reason for
   it, and any limitations or new trust assumptions.
3. Add or update tests when behavior changes, especially for invalid ballots,
   proofs, tally data, or other adversarial inputs.
4. Run `npm test`, `npm run demo`, and `npm run verify` before opening a pull
   request. CI runs these checks on pull requests. If a check cannot run,
   explain why in the pull request.
5. Update the README, design document, or schemas when their documented
   behavior changes. Do not commit generated `build/` or `out/` files.

## Report a security issue

Please do not post exploit details or sensitive data in a public issue or pull
request. Contact the repository maintainers privately through GitHub first.
If you cannot find a private contact route, open a public issue with only a
high-level description and ask for a private channel. The maintainers can then
coordinate a fix and disclosure.

Contributions are submitted under the repository's [ISC license](LICENSE).
