import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const modules = [
  { dir: '.', name: 'storage', goTypes: 'types,client' },
  { dir: 'media', name: 'media', goTypes: 'types,client,std-http' },
  { dir: 'contribution', name: 'contribution', goTypes: 'types,client' },
];
const check = process.argv.includes('--check');
const temporary = check ? fs.mkdtempSync(path.join(os.tmpdir(), 'stuhelper-storage-generate-')) : undefined;

try {
  for (const { dir, name, goTypes } of modules) {
    const contract = path.join(dir, 'contracts', `${name}.openapi.json`);
    const sdk = path.join(dir, 'sdk');
    const goFile = path.join(sdk, `${name}.gen.go`);
    const tsFile = path.join(sdk, `${name}.gen.ts`);
    const goOutput = check ? path.join(temporary, path.basename(goFile)) : goFile;
    const tsOutput = check ? path.join(temporary, path.basename(tsFile)) : tsFile;
    const options = { cwd: root, stdio: 'inherit' };

    if (!check) fs.mkdirSync(path.join(root, sdk), { recursive: true });
    execFileSync('go', ['tool', 'oapi-codegen', '-generate', goTypes, '-package', 'sdk', '-o', goOutput, contract], {
      ...options,
      env: { ...process.env, GOWORK: 'off' },
    });
    execFileSync('pnpm', ['exec', 'openapi-typescript', contract, '-o', tsOutput], options);

    if (check) {
      for (const [expected, actual] of [[goFile, goOutput], [tsFile, tsOutput]]) {
        assert.equal(fs.readFileSync(path.join(root, expected), 'utf8'), fs.readFileSync(actual, 'utf8'),
          `Generated contract differs: ${expected}`);
      }
    }
  }
} finally {
  if (temporary) fs.rmSync(temporary, { recursive: true, force: true });
}
