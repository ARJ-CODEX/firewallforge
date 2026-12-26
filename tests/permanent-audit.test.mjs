import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

test('permanent audit: execute claim in main before token consumption + profiles truncated', () => {
  const main = read('main.js');
  assert.ok(main.indexOf('if (executeBusy)') < main.indexOf('planStore.consume'));
  assert.match(main, /profilesTruncated: profileData\.truncated/);
  assert.match(read('app.js'), /profile list truncated at 100/);
});

test('permanent audit: absolute tool paths, exact IPC sender, atomic export', () => {
  const main = read('main.js');
  assert.doesNotMatch(main, /run\('(pkexec|ufw|ss)'/);
  assert.match(main, /frame\.url !== INDEX_URL/);
  assert.match(main, /event\.sender !== win\.webContents/);
  assert.match(main, /core\.atomicWriteFile\(choice\.filePath, text\)/);
  assert.match(main, /already applied and remain in effect/);
  assert.match(main, /STATUS_MAX_AGE_MS/);
  const app = read('app.js');
  assert.match(app, /Escape.*cancelPlan|cancelPlan.*Escape/s);
  assert.match(read('.gitignore'), /\.build-tmp\//);
  const pkg = JSON.parse(read('package.json'));
  const lock = JSON.parse(read('package-lock.json'));
  assert.equal(lock.version, pkg.version);
  assert.equal(lock.packages[''].version, pkg.version);
});
