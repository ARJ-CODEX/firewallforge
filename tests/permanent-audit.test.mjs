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
  assert.match(main, /profilesTruncated: lastProfilesTruncated/);
  assert.match(read('app.js'), /profile list truncated at 100/);
});
