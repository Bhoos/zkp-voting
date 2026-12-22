// Structural validation of the three published record formats. The schema files
// are the source of truth; this small validator implements the keywords they use.
import { readFileSync } from 'node:fs';

const schemas = Object.fromEntries(['election', 'board', 'tally'].map((name) => [
  name,
  JSON.parse(readFileSync(new URL(`../schemas/${name}.v${name === 'board' ? 2 : 1}.schema.json`, import.meta.url), 'utf8')),
]));

function validate(schema, value, root, path, errors) {
  if (schema.$ref) {
    validate(root.$defs[schema.$ref.slice('#/$defs/'.length)], value, root, path, errors);
    return;
  }
  const fail = (message) => errors.push(`${path}: ${message}`);
  if (schema.type) {
    const matches = schema.type === 'integer' ? Number.isSafeInteger(value)
      : schema.type === 'array' ? Array.isArray(value)
      : schema.type === 'object' ? value !== null && typeof value === 'object' && !Array.isArray(value)
      : typeof value === schema.type;
    if (!matches) {
      fail(`expected ${schema.type}`);
      return;
    }
  }
  if ('const' in schema && value !== schema.const) fail(`expected ${JSON.stringify(schema.const)}`);
  if (schema.enum && !schema.enum.includes(value)) fail(`expected one of ${schema.enum.join(', ')}`);
  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) fail(`must have at least ${schema.minLength} character(s)`);
    if (schema.pattern && !new RegExp(schema.pattern).test(value)) fail(`does not match ${schema.pattern}`);
  }
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) fail(`must be at least ${schema.minimum}`);
    if (schema.maximum !== undefined && value > schema.maximum) fail(`must be at most ${schema.maximum}`);
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) fail(`needs at least ${schema.minItems} item(s)`);
    if (schema.maxItems !== undefined && value.length > schema.maxItems) fail(`allows at most ${schema.maxItems} item(s)`);
    if (schema.uniqueItems && new Set(value.map((x) => JSON.stringify(x))).size !== value.length) fail('items must be unique');
    value.forEach((item, i) => validate(schema.items, item, root, `${path}[${i}]`, errors));
  }
  if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
    for (const key of schema.required ?? []) if (!(key in value)) errors.push(`${path}.${key}: is required`);
    for (const [key, item] of Object.entries(value)) {
      const property = schema.properties?.[key];
      if (property) validate(property, item, root, `${path}.${key}`, errors);
      else if (schema.additionalProperties === false) errors.push(`${path}.${key}: unknown field`);
      else if (typeof schema.additionalProperties === 'object') validate(schema.additionalProperties, item, root, `${path}.${key}`, errors);
    }
  }
}

export function validateRecords(election, board, tally) {
  const errors = [];
  for (const [name, value] of Object.entries({ election, board, tally })) {
    validate(schemas[name], value, schemas[name], name, errors);
  }
  if (errors.length) return errors;

  // Relationships among fields and files cannot be expressed by these schemas.
  const n = election.candidates.length;
  const sameLength = (path, values) => { if (values.length !== n) errors.push(`${path}: expected ${n} candidates, got ${values.length}`); };
  if (election.trustees.t > election.trustees.n) errors.push('election.trustees.t: exceeds trustee count');
  if (election.trustees.commitments.length !== election.trustees.n) errors.push('election.trustees.commitments: does not match trustee count');
  election.trustees.commitments.forEach((c, i) => {
    if (c.length !== election.trustees.t) errors.push(`election.trustees.commitments[${i}]: does not match threshold`);
  });
  if (election.voters.commitments.length > 2 ** election.voters.depth) errors.push('election.voters.commitments: exceeds tree capacity');
  if (election.verificationKey.nPublic !== 5 + 4 * n) errors.push('election.verificationKey.nPublic: does not match candidate count');
  if (election.verificationKey.IC.length !== election.verificationKey.nPublic + 1) errors.push('election.verificationKey.IC: does not match public input count');
  board.entries.forEach((b, i) => {
    sameLength(`board.entries[${i}].c1`, b.c1);
    sameLength(`board.entries[${i}].c2`, b.c2);
  });
  board.spoiled.forEach((s, i) => {
    for (const key of ['c1', 'c2', 'vote', 'rand']) sameLength(`board.spoiled[${i}].${key}`, s[key]);
  });
  const precinctIds = board.precincts.map((p) => p.id);
  const observerIds = election.observers.map((o) => o.id);
  if (new Set(observerIds).size !== observerIds.length) errors.push('election.observers: duplicate observer ID');
  const configuredPrecincts = new Set(election.observers.map((o) => o.precinctId));
  for (const id of configuredPrecincts) {
    const keys = election.observers.filter((o) => o.precinctId === id).map((o) => o.publicKey);
    if (keys.length < 2 || new Set(keys).size < 2) errors.push(`election.observers: precinct ${id} needs two distinct observer keys`);
  }
  if (configuredPrecincts.size !== precinctIds.length || precinctIds.some((id) => !configuredPrecincts.has(id))) {
    errors.push('board.precincts: must contain every election-configured precinct');
  }
  const paperIds = board.paperAccounting.map((p) => p.precinctId);
  if (new Set(precinctIds).size !== precinctIds.length) errors.push('board.precincts: duplicate precinct ID');
  if (new Set(paperIds).size !== paperIds.length) errors.push('board.paperAccounting: duplicate precinct ID');
  if (precinctIds.length !== paperIds.length || paperIds.some((id) => !precinctIds.includes(id))) {
    errors.push('board.paperAccounting: must contain one record for each precinct');
  }
  board.entries.forEach((b, i) => { if (!precinctIds.includes(b.precinctId)) errors.push(`board.entries[${i}].precinctId: unknown precinct`); });
  for (const key of ['aggregate', 'partials', 'counts']) sameLength(`tally.${key}`, tally[key]);
  const resultNames = Object.keys(tally.results);
  if (resultNames.length !== n || resultNames.some((name) => !election.candidates.includes(name))) {
    errors.push('tally.results: keys must match election candidates');
  }
  return errors;
}
