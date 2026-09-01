// Invariants of .github/workflows/publish-npm.yml. The workflow is the trust
// root of the npm lane; a change that breaks one of these is either a bug or a
// security regression, and must be made deliberately, here, in the same PR.
// Zero dependencies: `node --test 'tests/**/*.test.mjs'` runs it in relay CI.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const wf = readFileSync(new URL('../.github/workflows/publish-npm.yml', import.meta.url), 'utf8');
// Comments are documentation, not configuration; test the configuration.
const cfg = wf
  .split('\n')
  .filter((l) => !/^\s*#/.test(l))
  .join('\n');
const jobs = cfg.slice(cfg.indexOf('\njobs:'));
const buildJob = jobs.slice(jobs.indexOf('\n  build:'), jobs.indexOf('\n  publish:'));
const publishJob = jobs.slice(jobs.indexOf('\n  publish:'), jobs.indexOf('\n  lint-run-logs:'));
const lintJob = jobs.slice(jobs.indexOf('\n  lint-run-logs:'));

test('dispatch-only trigger; nothing runs on push, PR, or schedule', () => {
  const on = cfg.slice(cfg.indexOf('\non:'), cfg.indexOf('\npermissions:'));
  assert.match(on, /workflow_dispatch:/);
  assert.doesNotMatch(on, /\n\s{2}(push|pull_request|schedule|workflow_run|repository_dispatch):/);
});

test('workflow-level permissions are empty', () => {
  assert.match(cfg, /\npermissions: \{\}\n/);
});

test('one publish at a time, never cancelled mid-write', () => {
  assert.match(cfg, /\nconcurrency:\n\s+group: npm-publish\n\s+cancel-in-progress: false\n/);
});

test('three jobs: build and lint-run-logs have no id-token; publish is the only job with id-token: write', () => {
  assert.deepEqual([...jobs.matchAll(/\n  ([a-z-]+):\n/g)].map((m) => m[1]), ['build', 'publish', 'lint-run-logs']);
  assert.doesNotMatch(buildJob, /id-token/);
  assert.doesNotMatch(lintJob, /id-token|secrets\./);
  assert.match(buildJob, /permissions:\n\s+contents: read\n/);
  assert.match(publishJob, /permissions:\n\s+contents: read\n\s+id-token: write\n/);
  assert.equal((cfg.match(/id-token: write/g) || []).length, 1);
});

test('all jobs run on GitHub-hosted ubuntu-latest; build and publish in the production environment', () => {
  assert.match(lintJob, /runs-on: ubuntu-latest\n/);
  assert.doesNotMatch(lintJob, /blacksmith|self-hosted|environment:/);
  for (const job of [buildJob, publishJob]) {
    assert.match(job, /runs-on: ubuntu-latest\n/);
    assert.match(job, /environment: production\n/);
    assert.doesNotMatch(job, /blacksmith|self-hosted/);
  }
});

test('build refuses off main, and publish needs build and is skipped on dry runs', () => {
  assert.match(buildJob, /if: github\.ref == 'refs\/heads\/main'\n/);
  assert.match(publishJob, /needs: build\n/);
  assert.match(publishJob, /if: \$\{\{ !inputs\.dry_run \}\}\n/);
});

test('the lane kill switch is the first build step and checks the exact value', () => {
  const firstStep = buildJob.slice(buildJob.indexOf('    steps:')).split('\n      - ')[1];
  assert.match(firstStep, /NPM_PUBLISHER_LANE: \$\{\{ vars\.NPM_PUBLISHER_LANE \}\}/);
  assert.match(firstStep, /!= "github-actions-oidc" \]; then[\s\S]*exit 1/);
  assert.ok(firstStep.indexOf('actions/checkout') === -1, 'kill switch runs before checkout');
});

test('every action is pinned to a 40-hex commit SHA', () => {
  const uses = [...cfg.matchAll(/uses: ([^\s@]+)@(\S+)/g)];
  assert.ok(uses.length >= 6, `expected several uses:, got ${uses.length}`);
  for (const [, action, ref] of uses) {
    assert.match(ref, /^[0-9a-f]{40}$/, `${action} is pinned to '${ref}', not a commit SHA`);
  }
});

test('npm is pinned to an exact version and asserted after install', () => {
  assert.match(cfg, /NPM_VERSION: 11\.\d+\.\d+\n/);
  assert.match(cfg, /npm install -g "npm@\$NPM_VERSION"/);
  assert.match(cfg, /test "\$\(npm --version\)" = "\$NPM_VERSION"/);
  assert.doesNotMatch(cfg, /npm@latest|npm@\^/);
});

test('the ratified npm maintainer set is exact and sorted', () => {
  assert.match(cfg, /APPROVED_NPM_MAINTAINERS_JSON: '\["goodnight00","unobtainiumrock_three"\]'/);
});

test('both jobs verify the live npm owner set and bind the same observation before publish', () => {
  assert.match(buildJob, /maintainer_set_sha256: \$\{\{ steps\.maintainers\.outputs\.snapshot_sha256 \}\}/);
  assert.equal((cfg.match(/npm owner ls "\$PACKAGE"/g) || []).length, 2);
  const blocks = [...wf.matchAll(/<<'VERIFY_NPM_MAINTAINERS'\n([\s\S]*?)\n\s+VERIFY_NPM_MAINTAINERS/g)]
    .map((match) => match[1].split('\n').map((line) => line.replace(/^\s{10}/, '')).join('\n'));
  assert.equal(blocks.length, 2, 'the build and publish jobs each carry a verifier');
  assert.equal(blocks[0], blocks[1], 'the two verifier programs must be byte-identical');
  assert.match(buildJob, /snapshot_sha256=\$SNAPSHOT_SHA256/);
  assert.match(buildJob, /artifact\/npm-maintainer-set\.json/);
  assert.match(publishJob, /BUILD_MAINTAINER_SET_SHA256: \$\{\{ needs\.build\.outputs\.maintainer_set_sha256 \}\}/);
  assert.match(publishJob, /test "\$OBSERVATION_SHA256" = "\$EXPECTED_MAINTAINER_SET_SHA256"/);
  assert.match(publishJob, /test "\$CURRENT_MAINTAINER_SET_SHA256" = "\$BUILD_MAINTAINER_SET_SHA256"/);
  const guardAt = publishJob.indexOf('node "$RUNNER_TEMP/run-guard.mjs"');
  const ownerAt = publishJob.lastIndexOf('npm owner ls "$PACKAGE"');
  const publishAt = publishJob.indexOf('npm publish "$PUBLISH_TARBALL"');
  assert.ok(guardAt > 0 && ownerAt > guardAt && publishAt > ownerAt,
    'the live owner set is rechecked after the source guard and immediately before publish');
});

test('source checkout: private repo, read token, ref main, default depth, then an explicit unshallow of main only', () => {
  const checkouts = [...cfg.matchAll(/uses: actions\/checkout@[0-9a-f]{40}[^\n]*\n([\s\S]*?)(?=\n      - )/g)];
  assert.equal(checkouts.length, 2);
  for (const [, withBlock] of checkouts) {
    assert.match(withBlock, /repository: Sift-wiki\/sift-q-refactor/);
    assert.match(withBlock, /token: \$\{\{ secrets\.SIFT_Q_READ_TOKEN \}\}/);
    assert.match(withBlock, /ref: main/);
    // `fetch-depth: 0` is "all history for all branches and tags" and printed
    // the private repo's branch list into this public log. The default depth
    // (1) fetches exactly `ref`; history comes from the explicit unshallow
    // step below, not from a checkout input. `single-branch` is not an
    // actions/checkout input at all — the runner logged "Unexpected input(s)"
    // and fetched everything, while an earlier version of this test pinned
    // it. Only keys actions/checkout@v7 actually accepts may appear here.
    assert.doesNotMatch(withBlock, /fetch-depth: 0/);
    assert.doesNotMatch(withBlock, /single-branch/);
    const KNOWN = new Set(['allow-unsafe-pr-checkout', 'repository', 'ref', 'token', 'ssh-key', 'ssh-known-hosts', 'ssh-strict', 'ssh-user',
      'persist-credentials', 'path', 'clean', 'filter', 'sparse-checkout', 'sparse-checkout-cone-mode',
      'fetch-depth', 'fetch-tags', 'show-progress', 'lfs', 'submodules', 'set-safe-directory', 'github-server-url']);
    for (const [, key] of withBlock.matchAll(/\n\s{10}([a-z-]+):/g)) {
      assert.ok(KNOWN.has(key), `'${key}' is not an actions/checkout input; the runner would ignore it`);
    }
  }
  // The unshallow step directly follows each checkout, in both jobs.
  const unshallows = [...cfg.matchAll(/uses: actions\/checkout@[0-9a-f]{40}[^\n]*\n[\s\S]*?\n      - name: unshallow main only[^\n]*\n[\s\S]*?git fetch --unshallow --no-tags origin main\n/g)];
  assert.equal(unshallows.length, 2);
  for (const job of [buildJob, publishJob]) {
    assert.match(job, /git fetch --unshallow --no-tags origin main/);
    assert.match(job, /rev-parse --is-shallow-repository/);
    assert.match(job, /grep -v '\^refs\/remotes\/origin\/main\$'/);
  }
});

test('lint-run-logs fails the run on "Unexpected input(s)" in any completed job log', () => {
  assert.match(lintJob, /needs: \[build, publish\]\n/);
  assert.match(lintJob, /if: \$\{\{ always\(\)/);
  assert.match(lintJob, /permissions:\n\s+actions: read\n/);
  assert.doesNotMatch(lintJob, /uses:|SIFT_Q_READ_TOKEN|sift-q-refactor/);
  assert.match(lintJob, /actions\/runs\/\$RUN_ID\/jobs/);
  assert.match(lintJob, /curl -sSfL -H "Authorization: Bearer \$GH_TOKEN"[^\n]*\n[^\n]*actions\/jobs\/\$ID\/logs/);
  assert.match(lintJob, /\[ "\$CONCLUSION" = "skipped" \]/);
  assert.match(lintJob, /test -n "\$LOG" \|\|[^\n]*FAIL=1/);
  assert.match(lintJob, /NEEDLE='Unexpected input''\(s\)'/);
  assert.match(lintJob, /grep -nF "\$NEEDLE"/);
  assert.doesNotMatch(lintJob, /Unexpected input\(s\)/, 'the literal never appears in the job (its name is in every log header; its script is echoed)');
  assert.match(lintJob, /FAIL=1/);
  assert.match(lintJob, /cannot list this run's jobs"; exit 1/);
  assert.match(lintJob, /test -n "\$JOBS" \|\|[^\n]*exit 1/);
  assert.match(lintJob, /test "\$SCANNED" -ge 1 \|\|[^\n]*exit 1/);
  assert.match(lintJob, /exit \$FAIL/);
});

test('no npm credential, no registry-url, no corepack, provenance explicitly off', () => {
  assert.doesNotMatch(cfg, /NODE_AUTH_TOKEN|NPM_TOKEN|_authToken|registry-url|corepack/);
  assert.match(publishJob, /NPM_CONFIG_PROVENANCE: 'false'/);
  assert.doesNotMatch(cfg, /--provenance(?!=false)/);
});

test('publish job publishes the sha256-verified tarball with --ignore-scripts', () => {
  assert.match(publishJob, /test "\$ACTUAL" = "\$EXPECTED_SHA256"/);
  assert.match(publishJob, /npm publish "\$PUBLISH_TARBALL" --ignore-scripts --access public --loglevel verbose/);
  assert.match(buildJob, /tarball_sha256=\$SHA256/);
});

test('the full guard runs in the build job; the publish job re-runs it last before the write', () => {
  assert.match(buildJob, /node build\.mjs\n\s+node prepublish-guard\.mjs/);
  const guardAt = publishJob.indexOf('node "$RUNNER_TEMP/run-guard.mjs"');
  const publishAt = publishJob.indexOf('npm publish "$PUBLISH_TARBALL"');
  assert.ok(guardAt > 0 && publishAt > guardAt, 'guard precedes the publish');
  const between = publishJob.slice(guardAt, publishAt);
  assert.equal((between.match(/\n      - name:/g) || []).length, 1, 'the maintainer recheck and publish share the one step after the guard');
});

// R1 (security re-verify 2026-08-20): zero third-party code executes in the
// job that holds id-token: write. The publish job may run only the runner
// image's own toolchain, the exact pinned npm, and the guard from the fresh
// private checkout, against the sha256-pinned tarball the build job proved.
test('R1: no pnpm, no setup-node, no cache, no build in the publish job', () => {
  assert.doesNotMatch(publishJob, /pnpm/);
  assert.doesNotMatch(publishJob, /action-setup|setup-node/);
  assert.doesNotMatch(publishJob, /\bcache(?:-dependency-path)?:/);
  assert.doesNotMatch(publishJob, /build\.mjs/);
});

test('R1: the only dependency the publish job installs is the pinned npm itself', () => {
  const installs = [...publishJob.matchAll(/\b(?:npm|pnpm|yarn|corepack) (?:ci|install|add)\b[^\n]*/g)].map((m) => m[0]);
  // The publish job has no setup-node (R1), so the default global prefix is
  // /usr/local — root-owned on the runner image — and a plain `npm install
  // -g` EACCESs. Installed into an explicit runner-writable --prefix instead
  // and prepended to PATH (see the next test), so this is the one dependency
  // install this job performs.
  assert.deepEqual(installs, ['npm install -g --prefix "$npm_prefix" "npm@$NPM_VERSION"']);
});

test('R1: the pinned npm installs into a runner-writable prefix and is put on PATH for the rest of the job', () => {
  // Not the default global prefix (/usr/local, root-owned with no
  // setup-node in this job) — an explicit prefix under RUNNER_TEMP.
  assert.match(publishJob, /npm_prefix="\$RUNNER_TEMP\/npm-pinned"/);
  assert.match(publishJob, /npm install -g --prefix "\$npm_prefix" "npm@\$NPM_VERSION"/);
  // Prepended to PATH via GITHUB_PATH so every later `npm` in this job —
  // including `npm publish` — resolves to this exact pinned binary, not an
  // absolute path.
  assert.match(publishJob, /echo "\$npm_prefix\/bin" >> "\$GITHUB_PATH"/);
  assert.match(publishJob, /test "\$\("\$npm_prefix\/bin\/npm" --version\)" = "\$NPM_VERSION"/);
  // The only place `$npm_prefix/bin/npm` (an absolute path) may appear is
  // the version assertion right after install; every later npm invocation
  // in the job (npm publish, npm view) must be bare so it resolves through
  // the PATH this step set up via GITHUB_PATH.
  const prefixedNpmCalls = (publishJob.match(/\$npm_prefix\/bin\/npm\b/g) || []).length;
  assert.equal(prefixedNpmCalls, 1, 'the pinned prefix path should be used only in the post-install version assertion');
  assert.match(publishJob, /\n\s+npm publish "\$PUBLISH_TARBALL"/, 'npm publish must be a bare invocation, resolved via PATH');
  assert.match(publishJob, /\n\s+LATEST=\$\(npm view "\$PACKAGE" dist-tags\.latest/, 'npm view must be a bare invocation, resolved via PATH');
});

test('R1: the only actions in the publish job are SHA-pinned checkout and download-artifact', () => {
  const uses = [...publishJob.matchAll(/uses: (\S+)/g)].map((m) => m[1]);
  assert.deepEqual(
    uses.map((u) => u.split('@')[0]),
    ['actions/checkout', 'actions/download-artifact'],
  );
  for (const u of uses) {
    assert.match(u.split('@')[1] ?? '', /^[0-9a-f]{40}$/, `${u} is not SHA-pinned`);
  }
});

test('R1: the publish job re-runs every guard check except the build-job-only freshness check', () => {
  // Pin the CALL SITES, not just the imported names: a runner script that
  // imports a check but never invokes it must fail here.
  assert.match(publishJob, /const sha = verifyExactMain\(runGit\);/);
  assert.match(publishJob, /verifyGreenCi\(sha, runGh\)/);
  assert.match(publishJob, /verifyGreenReleaseGates\(sha, runGh\);/);
  assert.match(publishJob, /instanceof PublishGuardError/);
  assert.doesNotMatch(publishJob, /runPublishGuard/);
  // The check set is a contract with the private repo; the runner script
  // refuses if the guard exports a verify* check it neither calls nor
  // deliberately skips, so a check added there cannot be silently dropped here.
  assert.match(publishJob, /const CALLED = \["verifyExactMain", "verifyGreenCi", "verifyGreenReleaseGates"\];/);
  assert.match(publishJob, /const SKIPPED = \["verifyFreshBundle"\];/);
  assert.match(publishJob, /filter\(\(k\) => \/\^verify\[A-Z\]\/\.test\(k\) && !SKIPPED\.includes\(k\)\)/);
  assert.match(publishJob, /JSON\.stringify\(exported\) !== JSON\.stringify\(expected\)[\s\S]*?process\.exit\(1\)/);
  assert.doesNotMatch(publishJob, /verifyFreshBundle\(/, 'the freshness check is named as skipped, never called');
  // The runner script goes to RUNNER_TEMP, never into the checkout, so the
  // guard's clean-tree check still passes.
  assert.match(publishJob, /cat >"\$RUNNER_TEMP\/run-guard\.mjs"/);
});

test('publish refuses if main moved since build', () => {
  assert.match(publishJob, /BUILD_SHA: \$\{\{ needs\.build\.outputs\.source_sha \}\}/);
  assert.match(publishJob, /test "\$HEAD" = "\$BUILD_SHA" && test "\$MAIN" = "\$BUILD_SHA"/);
});
