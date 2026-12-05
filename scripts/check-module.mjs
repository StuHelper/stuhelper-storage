import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));

function checkScenarios(dir, manifest, adapter) {
  const read = file => fs.readFileSync(path.join(dir, file), 'utf8');
  const specs = manifest.specifications.map(read).join('\n');
  for (const [id, references] of Object.entries(manifest.scenario_tests)) {
    assert(specs.includes(`| ${id} |`), `Missing scenario ${id} in ${manifest.id} specifications`);
    assert(references.length > 0, `Scenario ${id} has no test references`);
    for (const reference of references) {
      const [file, name] = reference.split('#');
      if (adapter) {
        assert.match(file, /^(?:internal\/probe\/)?[a-z_]+_test\.go$/);
        assert.match(name, /^Test[A-Za-z0-9]+$/);
      }
      assert(read(file).includes(`func ${name}(t *testing.T)`), `Missing ${manifest.id} test: ${reference}`);
    }
  }
}

function checkBHpan(dir, manifest) {
  assert.equal(manifest.implementation, 'library');
  assert.deepEqual(manifest.required, []);
  assert.deepEqual(manifest.optional, []);

  const modulePath = 'github.com/StuHelper/stuhelper-storage/bhpan';
  const listed = execFileSync('go', ['list', '-deps', '-test', '-f', '{{if not .Standard}}{{.ImportPath}}{{end}}', './...'], {
    cwd: dir,
    env: { ...process.env, GOWORK: 'off' },
    encoding: 'utf8',
  });
  const imports = listed.trim().split(/\r?\n/).filter(Boolean);
  assert(imports.length > 0);
  for (const entry of imports) {
    // go list appends a test binary in brackets to rebuilt test packages.
    const [name] = entry.split(' ');
    assert(name === modulePath || name.startsWith(`${modulePath}/`) ||
      name === `${modulePath}_test` || name === `${modulePath}.test`, `Unexpected BHpan Go dependency: ${entry}`);
  }

  const source = JSON.parse(fs.readFileSync(path.join(dir, 'contracts/bhpan.source.json'), 'utf8'));
  assert.equal(source.path, 'contracts/bhpan.openapi.json');
  const bytes = fs.readFileSync(path.join(dir, source.path));
  const contract = JSON.parse(bytes);
  assert.equal(source.sha256, crypto.createHash('sha256').update(bytes).digest('hex'));
  assert.equal(source.contract_version, contract.info.version);
  assert.match(source.reference_revision, /^[0-9a-f]{40}$/);
  assert.equal(contract.openapi, '3.0.3');

  const identifiers = new Set();
  for (const [route, methods] of Object.entries(contract.paths)) {
    assert(route.startsWith('/'));
    for (const [method, operation] of Object.entries(methods)) {
      assert(['get', 'post', 'put', 'delete'].includes(method));
      assert(!identifiers.has(operation.operationId));
      identifiers.add(operation.operationId);
      assert(operation.responses['200']);
    }
  }
  console.log(`PASS: ${identifiers.size} BHpan provider operations`);
}

for (const [location, id] of [
  ['.', 'storage'],
  ['media', 'media'],
  ['contribution', 'storage-contribution'],
  ['bhpan', 'storage-bhpan'],
]) {
  const dir = path.join(root, location);
  const manifest = JSON.parse(fs.readFileSync(path.join(dir, 'module.json'), 'utf8'));
  assert.equal(manifest.id, id);
  const adapter = id === 'storage-bhpan';
  checkScenarios(dir, manifest, adapter);
  if (adapter) checkBHpan(dir, manifest);
  console.log(`PASS: ${Object.keys(manifest.scenario_tests).length} ${id} scenarios`);
}
