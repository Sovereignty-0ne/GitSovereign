'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const {
  GitSovereignOperationAdapter,
  GitSovereignOperationDenied,
} = require('../backend/git-operation-adapter');

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gitsov-adapter-'));
  const repo = path.join(root, 'repo');
  fs.mkdirSync(repo);
  execFileSync('git', ['init', repo]);
  execFileSync('git', ['-C', repo, 'config', 'user.email', 'test@example.invalid']);
  execFileSync('git', ['-C', repo, 'config', 'user.name', 'GitSovereign Test']);
  fs.writeFileSync(path.join(repo, 'README.md'), 'read-only fixture\n');
  execFileSync('git', ['-C', repo, 'add', 'README.md']);
  execFileSync('git', ['-C', repo, 'commit', '-m', 'fixture']);
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  return repo;
}

function makeScar() {
  const events = [];
  return {
    durable: true,
    events,
    async record(event) {
      events.push(event);
      return {
        event_hash: 'blake3-512:' + 'a'.repeat(128),
        signature: 'test-only-signature',
      };
    },
    async verifyChain() {
      return true;
    },
  };
}

function makeAdapter(repo, overrides = {}) {
  const scar = overrides.scar || makeScar();
  const verifyGateReceipt = overrides.verifyGateReceipt || (async (_receipt, expected) => ({
    ...expected,
    signature_verified: true,
    issuer: 'gateone',
    decision: 'ALLOW',
    authorization_id: 'gate-auth-1',
    expires_at_utc: new Date(Date.now() + 60_000).toISOString(),
  }));
  const verifyMachineKey = overrides.verifyMachineKey || (async () => ({
    verified: true,
    key_class: 'machine',
    key_id: 'provider-machine-key-1',
  }));
  return {
    scar,
    adapter: new GitSovereignOperationAdapter({
      repositories: { 'repo:test': repo },
      verifyGateReceipt,
      verifyMachineKey,
      scar,
    }),
  };
}

const task = {
  task_id: 'task-gitsov-1',
  // Genesis currently emits a bare SHA-256 envelope digest; the adapter also
  // accepts the explicit BLAKE3-512 DevAssist420 envelope profile.
  task_digest: 'b'.repeat(64),
};

test('read-only status requires GateOne, machine-key metadata, and signed SCAR receipts', async (t) => {
  const repo = fixture(t);
  const { adapter, scar } = makeAdapter(repo);
  const result = await adapter.execute({
    task,
    authorizationReceipt: { signed: 'opaque-gate-receipt' },
    repoId: 'repo:test',
    operation: 'status',
  });
  assert.equal(result.status, 'PASS');
  assert.equal(result.task_digest, task.task_digest);
  assert.match(result.output_digest, /^blake3-512:[0-9a-f]{128}$/);
  assert.deepEqual(
    scar.events.map((event) => event.kind),
    ['GIT_OPERATION_REQUESTED', 'GIT_OPERATION_COMPLETED'],
  );
});

test('GateOne task binding mismatch blocks before SCAR or Git execution', async (t) => {
  const repo = fixture(t);
  const scar = makeScar();
  const { adapter } = makeAdapter(repo, {
    scar,
    verifyGateReceipt: async () => ({
      signature_verified: true,
      issuer: 'gateone',
      decision: 'ALLOW',
      task_id: 'different-task',
      task_digest: task.task_digest,
      repo_id: 'repo:test',
      capability: 'git.read.status',
      authorization_id: 'auth-1',
      expires_at_utc: new Date(Date.now() + 60_000).toISOString(),
    }),
  });
  await assert.rejects(
    adapter.execute({ task, authorizationReceipt: {}, repoId: 'repo:test', operation: 'status' }),
    (error) => error instanceof GitSovereignOperationDenied &&
      error.code === 'GATEONE_RECEIPT_BINDING_INVALID',
  );
  assert.equal(scar.events.length, 0);
});

test('human signing metadata cannot satisfy the machine-signing requirement', async (t) => {
  const repo = fixture(t);
  const scar = makeScar();
  const { adapter } = makeAdapter(repo, {
    scar,
    verifyMachineKey: async () => ({
      verified: true,
      key_class: 'human',
      key_id: 'owner-key-1',
    }),
  });
  await assert.rejects(
    adapter.execute({ task, authorizationReceipt: {}, repoId: 'repo:test', operation: 'status' }),
    (error) => error.code === 'MACHINE_SIGNING_KEY_NOT_VERIFIED',
  );
  assert.equal(scar.events.length, 0);
});

test('expired GateOne receipt is rejected', async (t) => {
  const repo = fixture(t);
  const { adapter, scar } = makeAdapter(repo, {
    verifyGateReceipt: async (_receipt, expected) => ({
      ...expected,
      signature_verified: true,
      issuer: 'gateone',
      decision: 'ALLOW',
      authorization_id: 'expired-auth',
      expires_at_utc: '2000-01-01T00:00:00Z',
    }),
  });
  await assert.rejects(
    adapter.execute({ task, authorizationReceipt: {}, repoId: 'repo:test', operation: 'status' }),
    (error) => error.code === 'GATEONE_RECEIPT_EXPIRED',
  );
  assert.equal(scar.events.length, 0);
});

test('write and arbitrary operations are not exposed by the read-only adapter', async (t) => {
  const repo = fixture(t);
  const { adapter, scar } = makeAdapter(repo);
  await assert.rejects(
    adapter.execute({ task, authorizationReceipt: {}, repoId: 'repo:test', operation: 'push' }),
    (error) => error.code === 'OPERATION_NOT_ALLOWLISTED',
  );
  assert.equal(scar.events.length, 0);
});

test('SCAR must be durable before the adapter can be constructed', (t) => {
  const repo = fixture(t);
  const scar = makeScar();
  scar.durable = false;
  assert.throws(() => makeAdapter(repo, { scar }), /durable signed SCAR recorder/);
});


test('accepts Genesis bare BLAKE3-512 task envelope digests', async (t) => {
  const repo = fixture(t);
  const { adapter } = makeAdapter(repo);
  const blake3Task = {
    task_id: 'task-gitsov-blake3',
    task_digest: 'c'.repeat(128),
  };
  const result = await adapter.execute({
    task: blake3Task,
    authorizationReceipt: { signed: 'opaque-gate-receipt' },
    repoId: 'repo:test',
    operation: 'status',
  });
  assert.equal(result.status, 'PASS');
  assert.equal(result.task_digest, blake3Task.task_digest);
});
