// AA-051 (review R5-04): the task index survives a restart, and a tombstone is never cleared by a
// new delegation. Run from agents/worker_ts:  node --test test/persist.test.ts
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, appendFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';

import { parseConfig } from '../src/config.ts';
import { TaskIndex } from '../src/observer.ts';

const env = { AA_WORKER_CLIENT_SECRET: 's', AA_COORDINATOR_TOKEN: 'coordinator-token-0001',
  AA_AUTHZ_URL: 'http://127.0.0.1:1', AA_MCP_URL: 'http://127.0.0.1:2/mcp' };

function stateFile(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'aa-worker-state-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, 'task-index.jsonl');
}

test('configuration: state directory and tombstone floor', () => {
  const c = parseConfig([], env);
  assert.equal(c.stateDir, null);
  assert.equal(c.tombstoneRetentionS, 86400);
  assert.equal(parseConfig(['--state-dir', '/tmp/x'], env).stateDir, '/tmp/x');
  assert.equal(parseConfig([], { ...env, AA_WORKER_STATE_DIR: '/tmp/y' }).stateDir, '/tmp/y');
  assert.equal(parseConfig(['--tombstone-retention-s', '7'], env).tombstoneRetentionS, 7);
  assert.throws(() => parseConfig(['--state-dir', 'relative/dir'], env), /state dir/);
});

test('fa: a task id held before a restart is answered explicitly and cannot be bound to a new task', (t) => {
  const file = stateFile(t);
  const before = new TaskIndex(3600, Date.now, { stateFile: file });
  before.created('a-1', 'c');
  assert.equal(before.bind('a-1', 'task-1', 'coordinator-py', 'k'), true);
  before.state('a-1', 'TASK_STATE_COMPLETED', '2026-11-17T10:00:02.000Z');

  const after = new TaskIndex(3600, Date.now, { stateFile: file });     // the restart
  assert.deepEqual(after.byTaskId('task-1'), []);
  const said = after.evictedFor('task-1');
  assert.deepEqual(said.map((e) => [e.task_id, e.a2a_task_id, e.reason]), [['task-1', 'a-1', 'unknown_before_restart']]);
  assert.equal(after.created('b-1', 'c'), true);
  assert.equal(after.bind('b-1', 'task-1', 'coordinator-py', 'other-key'), false);   // never another task
  assert.deepEqual(after.byTaskId('task-1'), []);
  assert.equal(after.lookupComplete('task-1'), true);
  assert.equal(after.lookupComplete('task-never'), true);

  const again = new TaskIndex(3600, Date.now, { stateFile: file });     // and after a second restart
  assert.deepEqual(again.evictedFor('task-1').map((e) => e.reason), ['unknown_before_restart']);
  assert.equal(again.created('c-1', 'c'), true);
  assert.equal(again.bind('c-1', 'task-1', 'coordinator-py', 'k'), false);
  assert.equal(again.created('c-2', 'c'), true);
  assert.equal(again.bind('c-2', 'task-2', 'coordinator-py', 'k'), true);              // a new id is fine
});

test('fa: an eviction tombstone is not cleared by a new delegation, and survives a restart', (t) => {
  const file = stateFile(t);
  let now = 1_000_000;
  const index = new TaskIndex(10, () => now, { stateFile: file });
  index.created('a-1', 'c');
  index.bind('a-1', 'task-1', 'coordinator-py', 'k');
  index.state('a-1', 'TASK_STATE_COMPLETED', 't');
  now += 10_001;
  assert.deepEqual(index.evictedFor('task-1').map((e) => e.reason), ['retention_time']);
  index.created('a-2', 'c');
  assert.equal(index.bind('a-2', 'task-1', 'coordinator-py', 'k'), false);  // R5-04: used to clear the tombstone
  assert.deepEqual(index.byTaskId('task-1'), []);
  assert.deepEqual(index.evictedFor('task-1').map((e) => e.reason), ['retention_time']);
  const after = new TaskIndex(10, () => now, { stateFile: file });
  assert.deepEqual(after.evictedFor('task-1').map((e) => [e.a2a_task_id, e.reason]), [['a-1', 'retention_time']]);
});

test('without a state directory a tombstone still holds the id (no restart protection, said in the ready line)', () => {
  let now = 1_000_000;
  const index = new TaskIndex(10, () => now);
  index.created('a-1', 'c');
  index.bind('a-1', 'task-1', 'coordinator-py', 'k');
  index.state('a-1', 'TASK_STATE_COMPLETED', 't');
  now += 10_001;
  index.created('a-2', 'c');
  assert.equal(index.bind('a-2', 'task-1', 'coordinator-py', 'k'), false);
});

test('tombstones are kept for the floor, then forgotten: a lookup that finds nothing is then incomplete', (t) => {
  const file = stateFile(t);
  let now = 1_000_000;
  const index = new TaskIndex(1, () => now, { stateFile: file, tombstoneRetentionS: 100 });
  index.created('a-1', 'c');
  index.bind('a-1', 'task-1', 'coordinator-py', 'k');
  index.state('a-1', 'TASK_STATE_COMPLETED', 't');
  now += 1_001;
  assert.equal(index.evictedFor('task-1').length, 1);
  now += 99_000;
  assert.equal(index.evictedFor('task-1').length, 1);                    // inside the floor
  now += 2_000;
  assert.deepEqual(index.evictedFor('task-1'), []);
  assert.equal(index.lookupComplete('task-1'), false);
  const after = new TaskIndex(1, () => now, { stateFile: file, tombstoneRetentionS: 100 });
  assert.deepEqual(after.evictedFor('task-1'), []);
  assert.equal(after.lookupComplete('task-1'), false);                   // the restart does not make it complete
  const third = new TaskIndex(1, () => now, { stateFile: file, tombstoneRetentionS: 100 });
  assert.equal(third.lookupComplete('task-1'), false);                   // nor does a second one
});

test('a damaged state file is not trusted to be whole: lookups that find nothing say incomplete', (t) => {
  const file = stateFile(t);
  const index = new TaskIndex(3600, Date.now, { stateFile: file });
  index.created('a-1', 'c');
  index.bind('a-1', 'task-1', 'coordinator-py', 'k');
  appendFileSync(file, '{"t":"bind","task_id":\n');
  const after = new TaskIndex(3600, Date.now, { stateFile: file });
  assert.deepEqual(after.evictedFor('task-1').map((e) => e.reason), ['unknown_before_restart']);
  assert.equal(after.lookupComplete('task-unknown'), false);
  writeFileSync(file, 'not json at all\n');
  const worse = new TaskIndex(3600, Date.now, { stateFile: file });
  assert.equal(worse.lookupComplete('task-1'), false);
});

test('the state file holds ids and times only: no caller, no grant, no parameters', (t) => {
  const file = stateFile(t);
  const index = new TaskIndex(3600, Date.now, { stateFile: file });
  index.created('a-1', 'c');
  index.bind('a-1', 'task-1', 'coordinator-py', 'secret-looking-key');
  const text = readFileSync(file, 'utf8');
  assert.ok(text.includes('task-1') && text.includes('a-1'));
  assert.ok(!text.includes('coordinator-py') && !text.includes('secret-looking-key'));
});
