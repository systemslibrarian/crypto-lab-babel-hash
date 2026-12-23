/**
 * Student Challenge: every mutation below breaks the CHALLENGER or the
 * CHECKER (never the display), and each must be caught by a named owning
 * assertion in an executed test. Syntax, import and unrelated runtime failures
 * do not count. Adapted from crypto-lab-nonce-collision's runner of the same
 * name; the restored source must pass the same tests it passed before.
 *
 * Writes the tracked docs evidence and a CI copy under test-results.
 */
import { cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'babel-hash-challenge-mutations-'));
const C = "src/challenge/forge-challenge.ts";
const TESTS = ["src/__tests__/forge-challenge.test.ts"];
const digest = (text) => createHash('sha256').update(text).digest('hex');
const originals = Object.fromEntries([C].map((file) => [file, readFileSync(join(root, file), 'utf8')]));
const lockedRunner = JSON.parse(readFileSync(join(root, 'package-lock.json'), 'utf8')).packages['node_modules/crypto-lab-hidden-bit'];

/** Each mutation names the test title that must fail with an assertion. */
const owners = {
  "scorer accepts a tagged message": "wins only for a valid raw tag on a message that was never tagged",
  "scorer accepts any tag": "wins only for a valid raw tag on a message that was never tagged",
  "HMAC control uses the prefix MAC": "reproduces the shared prefix and HMAC fixture independently",
  "prefix MAC keyed as a suffix": "reproduces the shared prefix and HMAC fixture independently",
  "biased secret length": "draws the secret length 16 when published, else uniformly in 8..32 by rejection",
  "secret length leaked": "hides the secret length unless the exercise publishes it",
  "verify always accepts": "verify answers the true tuple verdict and counts against its limit",
  "33rd verify permitted": "verify answers the true tuple verdict and counts against its limit",
  "fifth tag permitted": "tags at most 4 messages, and refuses malformed input with exact messages",
  "forgotten sticky failure": "verify answers the true tuple verdict and counts against its limit",
  "31-byte tag accepted": "tags at most 4 messages, and refuses malformed input with exact messages",
  "oversized forgery accepted": "tags at most 4 messages, and refuses malformed input with exact messages",
  "scored with a query outstanding": "rejects a result while a query is outstanding, and closes after finish",
  "game stays open after finish": "rejects a result while a query is outstanding, and closes after finish",
  "257-byte tag query accepted": "tags at most 4 messages, and refuses malformed input with exact messages",
  "oversized verify message accepted": "tags at most 4 messages, and refuses malformed input with exact messages",
  "published game uses another length": "draws the secret length 16 when published, else uniformly in 8..32 by rejection",
  "hidden length range shifted": "draws the secret length 16 when published, else uniformly in 8..32 by rejection",
  "secret not drawn with crypto randomness": "draws a fresh secret from crypto randomness in every game",
  "replay reported as a rejected tag": "names each outcome in plain words",
};

/** [name, [[file, before, after], ...]] — each anchor must occur exactly once. */
const mutations = [
  ["scorer accepts a tagged message", [[C, "const won = isFresh && valid;", "const won = (isFresh || !isFresh) && valid;"]]],
  ["scorer accepts any tag", [[C, "const won = isFresh && valid;", "const won = isFresh && (valid || forgery.tag.length === 32);"]]],
  ["HMAC control uses the prefix MAC", [[C, "return mode === 'hmac' ? hmacHex(secret, message) : sha256PrefixMacBytes(secret, message);", "return mode === ('none' as MacMode) ? hmacHex(secret, message) : sha256PrefixMacBytes(secret, message);"]]],
  ["prefix MAC keyed as a suffix", [[C, ": sha256PrefixMacBytes(secret, message);", ": sha256PrefixMacBytes(message, secret);"]]],
  ["biased secret length", [[C, "if (v < 250) return 8 + (v % 25);", "return 8 + (v % 25);"]]],
  ["secret length leaked", [[C, "secretLength: mode === 'prefix-known' ? 16 : null }", "secretLength: secret.length }"]]],
  ["verify always accepts", [[C, "return run(async () => equalBytes(hexToBytes(await macHex(mode, secret, candidate.message)), candidate.tag));", "return run(async () => candidate.tag.length === 32);"]]],
  ["33rd verify permitted", [[C, "if (verifies >= VERIFY_LIMIT) throw", "if (verifies > VERIFY_LIMIT) throw"]]],
  ["fifth tag permitted", [[C, "if (tags >= TAG_LIMIT) throw", "if (tags > TAG_LIMIT) throw"]]],
  ["forgotten sticky failure", [[C, "if (failure) throw failure;", "if (false) throw failure;"]]],
  ["31-byte tag accepted", [[C, "if (tag.length !== 32) throw", "if (tag.length !== 31 && tag.length !== 32) throw"]]],
  ["oversized forgery accepted", [[C, "bytesArg(r.message, 'The forged message', MAX_FORGERY_BYTES)", "bytesArg(r.message, 'The forged message', MAX_FORGERY_BYTES + 1)"]]],
  ["scored with a query outstanding", [[C, "if (pending !== 0) return fail(", "if (false) return fail("]]],
  ["game stays open after finish", [[C, "if (closed) throw new Error('This game is already closed.');", "if (closed && failure) throw new Error('This game is already closed.');"]]],
  ["257-byte tag query accepted", [[C, "bytesArg(arg, 'A message to tag', MAX_QUERY_BYTES)", "bytesArg(arg, 'A message to tag', MAX_QUERY_BYTES + 1)"]]],
  ["oversized verify message accepted", [[C, "bytesArg(raw[0], 'The message to verify', MAX_FORGERY_BYTES)", "bytesArg(raw[0], 'The message to verify', MAX_FORGERY_BYTES + 1)"]]],
  ["published game uses another length", [[C, "if (mode === 'prefix-known') return 16;", "if (mode === 'prefix-known') return 17;"]]],
  ["hidden length range shifted", [[C, "if (v < 250) return 8 + (v % 25);", "if (v < 250) return 9 + (v % 25);"]]],
  ["secret not drawn with crypto randomness", [[C, "randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n))", "randomBytes: (n) => new Uint8Array(n)"]]],
  ["replay reported as a rejected tag", [[C, "title: won ? WON_TITLE : !isFresh ? REPLAY_TITLE : REJECTED_TITLE,", "title: won ? WON_TITLE : isFresh ? REPLAY_TITLE : REJECTED_TITLE,"]]],
];

const evidence = {
  recordedAt: new Date().toISOString(),
  baselinePassed: 0,
  baselineBuildPassed: false,
  baselineArtifactSha256: '',
  validationCommand: 'npm run build',
  sources: Object.fromEntries(Object.entries(originals).map(([file, text]) => [file, digest(text)])),
  testsSha256: Object.fromEntries(TESTS.map((file) => [file, digest(readFileSync(join(root, file), 'utf8'))])),
  runnerSha256: digest(readFileSync(fileURLToPath(import.meta.url), 'utf8')),
  sharedRunner: { resolved: lockedRunner.resolved, integrity: lockedRunner.integrity },
  mutations: [],
  restoredPassed: 0,
  restored: false,
  allKilled: false,
};

function artifactSha256() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk(dist);
  const hash = createHash('sha256');
  for (const file of files) {
    hash.update(file.slice(dist.length + 1));
    hash.update(readFileSync(file));
  }
  return hash.digest('hex');
}

function requireBuild(label) {
  const result = spawnSync('npm', ['run', 'build'], { cwd: temporary, encoding: 'utf8', timeout: 300_000, maxBuffer: 16 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error(`${label} did not typecheck and build: ${result.error ?? result.stdout + result.stderr}`);
  return artifactSha256();
}

function runTests() {
  const reportPath = join(temporary, 'mutation-test-report.json');
  rmSync(reportPath, { force: true });
  const result = spawnSync(process.execPath, [join(root, 'node_modules/vitest/vitest.mjs'), 'run', ...TESTS, '--reporter=json', `--outputFile=${reportPath}`, '--maxWorkers=2'], {
    cwd: temporary, encoding: 'utf8', timeout: 600_000, maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  let report;
  try { report = JSON.parse(readFileSync(reportPath, 'utf8')); }
  catch { throw new Error(`Vitest did not return a test report: ${result.stderr}\n${result.stdout.slice(-1500)}`); }
  const failedAssertions = report.testResults.flatMap((file) => file.assertionResults
    .filter((test) => test.status === 'failed')
    .map((test) => ({ name: test.fullName, messages: test.failureMessages })));
  return { code: result.status, report, failedAssertions };
}

const restoreAll = () => { for (const [file, text] of Object.entries(originals)) writeFileSync(join(temporary, file), text); };
const SKIP = new Set(['node_modules', '.git', 'dist', 'test-results', 'playwright-report']);

try {
  cpSync(root, temporary, { recursive: true, filter: (src) => !SKIP.has(src.slice(root.length + 1).split(/[\\/]/)[0]) });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');
  evidence.baselineArtifactSha256 = requireBuild('Baseline');
  evidence.baselineBuildPassed = true;
  const baseline = runTests();
  if (baseline.code !== 0 || baseline.report.numPassedTests < 1) throw new Error('Baseline tests must pass before checking mutations.');
  evidence.baselinePassed = baseline.report.numPassedTests;
  console.log(`Baseline: ${baseline.report.numPassedTests} tests passed.`);
  for (const [name, edits] of mutations) {
    restoreAll();
    for (const [file, before, after] of edits) {
      const current = readFileSync(join(temporary, file), 'utf8');
      if (current.split(before).length !== 2) throw new Error(`Mutation anchor must occur exactly once: ${name}`);
      writeFileSync(join(temporary, file), current.replace(before, after));
    }
    const mutantArtifactSha256 = requireBuild(`Mutation ${name}`);
    if (mutantArtifactSha256 === evidence.baselineArtifactSha256) throw new Error(`Mutation ${name} did not change the production artifact hash.`);
    const result = runTests();
    if (result.code === 0) throw new Error(`SURVIVED: ${name}`);
    const owner = result.failedAssertions.find((test) => test.name.endsWith(owners[name]));
    if (!owner || !owner.messages.some((message) => /AssertionError|promise resolved .*instead of rejecting|expected .* to (throw|be|equal)/s.test(message))) {
      throw new Error(`Mutation ${name} did not fail its named owning assertion (${owners[name]}); failures were: ${result.failedAssertions.map((t) => t.name).join(' | ')}`);
    }
    evidence.mutations.push({
      name,
      owner: owner.name,
      failureMessages: owner.messages.map((m) => m.slice(0, 600)),
      otherFailures: result.failedAssertions.filter((t) => t !== owner).map((t) => t.name),
      typecheckPassed: true,
      buildPassed: true,
      baselineArtifactSha256: evidence.baselineArtifactSha256,
      mutantArtifactSha256,
      mutatedSha256: Object.fromEntries(edits.map(([file]) => [file, digest(readFileSync(join(temporary, file), 'utf8'))])),
      killed: true,
    });
    console.log(`KILLED: ${name} (${owner.name}).`);
  }
  restoreAll();
  const restoredArtifactSha256 = requireBuild('Restoration');
  const restored = runTests();
  evidence.restoredPassed = restored.report.numPassedTests;
  evidence.restored = restored.code === 0 && evidence.restoredPassed === evidence.baselinePassed
    && restoredArtifactSha256 === evidence.baselineArtifactSha256
    && Object.entries(originals).every(([file, text]) => digest(readFileSync(join(temporary, file), 'utf8')) === digest(text)
      && digest(readFileSync(join(root, file), 'utf8')) === digest(text));
  if (!evidence.restored) throw new Error('The restored tests or original source integrity check failed.');
  evidence.restoredArtifactSha256 = restoredArtifactSha256;
  evidence.allKilled = evidence.mutations.length === mutations.length;
  console.log(`All ${mutations.length} challenger and checker mutations were detected by executed tests; restored source passes ${evidence.restoredPassed} tests.`);
} finally {
  mkdirSync(join(root, 'test-results'), { recursive: true });
  const contents = JSON.stringify(evidence, null, 2) + '\n';
  writeFileSync(join(root, 'test-results/student-challenge-mutations.json'), contents);
  const evidenceDirectory = resolve(root, '..', '..', 'docs', 'evidence');
  mkdirSync(evidenceDirectory, { recursive: true });
  writeFileSync(join(evidenceDirectory, 'student-challenge-mutations.json'), contents);
  rmSync(temporary, { recursive: true, force: true });
}
