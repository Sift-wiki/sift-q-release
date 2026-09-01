import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const workflow = readFileSync(new URL('../.github/workflows/publish-npm.yml', import.meta.url), 'utf8');
const blocks = [...workflow.matchAll(/<<'VERIFY_NPM_MAINTAINERS'\n([\s\S]*?)\n\s+VERIFY_NPM_MAINTAINERS/g)]
  .map((match) => match[1].split('\n').map((line) => line.replace(/^\s{10}/, '')).join('\n'));

assert.equal(blocks.length, 2);
assert.equal(blocks[0], blocks[1]);

const APPROVED = '["goodnight00","unobtainiumrock_three"]';

function verify(lines) {
  const dir = mkdtempSync(join(tmpdir(), 'sift-q-maintainers-'));
  try {
    const script = join(dir, 'verify.mjs');
    const observed = join(dir, 'observed.txt');
    const output = join(dir, 'observation.json');
    writeFileSync(script, blocks[0]);
    writeFileSync(observed, lines);
    const result = spawnSync(process.execPath, [script, observed, output, APPROVED, '@sift-wiki/q'], {
      encoding: 'utf8',
    });
    return { result, observation: JSON.parse(readFileSync(output, 'utf8')) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('accepts exactly the two ratified owners and emits a stable sorted observation', () => {
  const { result, observation } = verify(
    'unobtainiumrock_three <unobtainiumrock@proton.me>\n' +
      'goodnight00 <startsifting@gmail.com>\n',
  );
  assert.equal(result.status, 0, result.stderr);
  assert.equal(observation.status, 'accepted');
  assert.deepEqual(observation.observed.map(({ username }) => username), [
    'goodnight00',
    'unobtainiumrock_three',
  ]);
  assert.deepEqual(observation.missing, []);
  assert.deepEqual(observation.unexpected, []);
});

test('refuses an unexpected owner (live drift mutation)', () => {
  const { result, observation } = verify(
    'goodnight00 <startsifting@gmail.com>\n' +
      'unobtainiumrock <unobtainiumrock@gmail.com>\n' +
      'unobtainiumrock_three <unobtainiumrock@proton.me>\n',
  );
  assert.notEqual(result.status, 0);
  assert.equal(observation.status, 'refused');
  assert.deepEqual(observation.unexpected, ['unobtainiumrock']);
});

test('refuses a missing owner', () => {
  const { result, observation } = verify('goodnight00 <startsifting@gmail.com>\n');
  assert.notEqual(result.status, 0);
  assert.deepEqual(observation.missing, ['unobtainiumrock_three']);
});

test('refuses malformed, empty, and duplicate registry observations', () => {
  for (const lines of [
    'not a maintainer record\n',
    '',
    'goodnight00 <startsifting@gmail.com>\n' +
      'goodnight00 <startsifting@gmail.com>\n' +
      'unobtainiumrock_three <unobtainiumrock@proton.me>\n',
  ]) {
    const { result, observation } = verify(lines);
    assert.notEqual(result.status, 0);
    assert.equal(observation.status, 'refused');
    assert.ok(observation.reason);
  }
});
