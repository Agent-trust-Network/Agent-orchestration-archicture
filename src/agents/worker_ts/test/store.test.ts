// AA-047: the worker's task index and store. Run from agents/worker_ts:  node --test test/store.test.ts
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { parseConfig } from '../src/config.ts';
import { delegationKey } from '../src/delegation.ts';
import { RetainingTaskStore, TaskIndex } from '../src/observer.ts';

const env = { AA_WORKER_CLIENT_SECRET: 's', AA_COORDINATOR_TOKEN: 'coordinator-token-0001',
  AA_AUTHZ_URL: 'http://127.0.0.1:1', AA_MCP_URL: 'http://127.0.0.1:2/mcp' };
const task = (id: string, state: number, history: unknown[] = []) => ({ id, contextId: 'c', status: { state, timestamp: 't', message: undefined },
  artifacts: [], history, metadata: undefined }) as never;
const SUBMITTED = 1, WORKING = 2, COMPLETED = 3, FAILED = 4;

test('configuration: retention by time and by count', () => {
  const c = parseConfig([], env);
  assert.equal(c.taskRetentionS, 3600);
  assert.equal(c.maxTasks, 10000);
  assert.equal(parseConfig(['--max-tasks', '7'], env).maxTasks, 7);
  assert.equal(parseConfig([], { ...env, AA_MAX_TASKS: '9' }).maxTasks, 9);
  assert.throws(() => parseConfig(['--max-tasks', '0'], env), /max tasks/);
});

test('a task id is bound to one A2A task; a second binding is refused and changes nothing', () => {
  const index = new TaskIndex(3600);
  assert.equal(index.created('a-1', 'c1'), true);
  assert.equal(index.bind('a-1', 'task-1', 'coordinator-py', 'k1'), true);
  index.state('a-1', 'TASK_STATE_COMPLETED', '2026-11-17T10:00:02.000Z');
  index.created('a-2', 'c2');
  assert.equal(index.bind('a-2', 'task-1', 'coordinator-py', 'k2'), false);
  index.state('a-2', 'TASK_STATE_REJECTED', '2026-11-17T10:00:03.000Z');
  const got = index.byTaskId('task-1');
  assert.deepEqual(got.map((r) => r.a2a_task_id), ['a-1']);
  assert.deepEqual(got[0].state_history.map((s) => s.state), ['TASK_STATE_COMPLETED']);
  assert.deepEqual(index.boundTo('task-1'), { a2aTaskId: 'a-1', caller: 'coordinator-py', key: 'k1' });
  assert.equal(index.boundTo('task-2'), null);
});

test('delegation key: same grant and parameters give the same key whatever the key order', () => {
  const p = { vendor_id: 'V-100', currency: 'USD', lines: [{ sku: 'S', qty: 3, unit_minor: 15000 }] };
  const q = { lines: [{ unit_minor: 15000, qty: 3, sku: 'S' }], currency: 'USD', vendor_id: 'V-100' };
  assert.equal(delegationKey({ task_id: 't', grant_id: 'g', parameters: p }), delegationKey({ task_id: 't', grant_id: 'g', parameters: q }));
  assert.notEqual(delegationKey({ task_id: 't', grant_id: 'g', parameters: p }), delegationKey({ task_id: 't', grant_id: 'g2', parameters: p }));
  assert.notEqual(delegationKey({ task_id: 't', grant_id: 'g', parameters: p }),
    delegationKey({ task_id: 't', grant_id: 'g', parameters: { ...p, lines: [{ sku: 'S', qty: 4, unit_minor: 15000 }] } }));
});

test('eviction by time says so, with the reason', () => {
  let now = 1_000_000;
  const index = new TaskIndex(10, () => now);
  index.created('a-1', 'c');
  index.bind('a-1', 'task-1', 'coordinator-py', 'k');
  index.state('a-1', 'TASK_STATE_COMPLETED', 't');
  assert.deepEqual(index.evictedFor('task-1'), []);
  now += 10_001;
  assert.deepEqual(index.byTaskId('task-1'), []);
  const gone = index.evictedFor('task-1');
  assert.equal(gone.length, 1);
  assert.deepEqual([gone[0].task_id, gone[0].a2a_task_id, gone[0].reason], ['task-1', 'a-1', 'retention_time']);
  assert.equal(index.lookupComplete('task-1'), true);
  assert.equal(index.lookupComplete('task-never'), true);
});

test('eviction by count: finished tasks only, unbound ones first, oldest first; a full worker refuses', () => {
  const index = new TaskIndex(3600, Date.now, { maxTasks: 3, maxTombstones: 1 });
  for (const n of [1, 2]) {
    index.created(`a-${n}`, 'c');
    index.bind(`a-${n}`, `task-${n}`, 'coordinator-py', 'k');
    index.state(`a-${n}`, 'TASK_STATE_COMPLETED', 't');
  }
  index.created('dup', 'c');                                   // a rejected duplicate: never bound
  index.state('dup', 'TASK_STATE_REJECTED', 't');
  assert.equal(index.created('a-3', 'c'), true);               // evicts the unbound one, not task-1
  index.bind('a-3', 'task-3', 'coordinator-py', 'k');
  assert.equal(index.byTaskId('task-1').length, 1);
  assert.equal(index.created('a-4', 'c'), true);               // a-3 is still running: the oldest finished goes
  index.bind('a-4', 'task-4', 'coordinator-py', 'k');
  assert.deepEqual(index.byTaskId('task-1'), []);
  assert.deepEqual(index.evictedFor('task-1').map((e) => e.reason), ['retention_count']);
  assert.equal(index.created('a-5', 'c'), true);               // task-2 goes; its tombstone pushes task-1's out
  index.bind('a-5', 'task-5', 'coordinator-py', 'k');
  assert.deepEqual(index.evictedFor('task-1'), []);
  assert.equal(index.lookupComplete('task-1'), false);         // the index can no longer say it never held it
  assert.equal(index.lookupComplete('task-5'), true);
  assert.equal(index.created('a-6', 'c'), false);              // three running tasks: nothing to evict
  assert.equal(index.size, 3);
});

test('store: a finished task is final, state never goes back, history takes no later user message', async () => {
  const index = new TaskIndex(3600);
  const store = new RetainingTaskStore(index);
  const user = (id: string) => ({ messageId: id, role: 1, parts: [] });
  const agent = (id: string) => ({ messageId: id, role: 2, parts: [] });
  index.created('a-1', 'c');
  await store.save(task('a-1', SUBMITTED, [user('m1')]));
  await store.save(task('a-1', WORKING, [user('m1')]));
  await store.save(task('a-1', SUBMITTED, [user('m1')]));                      // a stale snapshot
  assert.equal((await store.load('a-1'))?.status?.state, WORKING);
  await store.save(task('a-1', WORKING, [user('retry'), user('m1'), agent('s1')]));
  assert.deepEqual((await store.load('a-1'))?.history.map((m) => m.messageId), ['m1', 's1']);
  index.state('a-1', 'TASK_STATE_COMPLETED', 't');
  await store.save(task('a-1', COMPLETED, [user('m1'), agent('s1')]));
  const done = await store.load('a-1');
  await store.save(task('a-1', FAILED, [user('m1')]));
  await store.save(task('a-1', COMPLETED, [user('other'), user('m1')]));
  assert.deepEqual(await store.load('a-1'), done);
  await store.save(task('never-created', WORKING));                            // unknown to the index: not kept
  assert.equal(await store.load('never-created'), undefined);
});

test('100,000 tasks: created, bound, failed, saved, in seconds; lookups stay fast; memory is bounded by the count', async () => {
  const N = 100_000;
  const index = new TaskIndex(3600);                           // default count: 10,000
  const store = new RetainingTaskStore(index);
  const marks: Record<string, number> = {};
  const t0 = performance.now();
  for (let i = 0; i < N; i++) {
    const id = `a2a-${i}`;
    assert.equal(index.created(id, `ctx-${i}`), true);
    index.state(id, 'TASK_STATE_SUBMITTED', '2026-11-17T10:00:00.000Z');
    index.bind(id, `task-${i}`, 'coordinator-py', 'k');
    await store.save(task(id, FAILED));
    index.state(id, 'TASK_STATE_FAILED', '2026-11-17T10:00:00.000Z');
    if ([1000, 10_000, 50_000, N].includes(i + 1)) marks[i + 1] = Math.round(performance.now() - t0) / 1000;
  }
  const t1 = performance.now();
  const last = index.byTaskId(`task-${N - 1}`).length;
  const first = index.evictedFor('task-0').map((e) => e.reason);
  const lookupMs = performance.now() - t1;
  console.log(JSON.stringify({ create_seconds_at: marks, lookup_ms: Math.round(lookupMs * 100) / 100, kept: index.size }));
  assert.ok(marks[N] < 20, `100,000 tasks took ${marks[N]} s`);
  assert.equal(index.size, 10_000);
  assert.equal(store.size, 10_000);
  assert.equal(last, 1);
  assert.deepEqual(first, ['retention_count']);
  assert.ok(lookupMs < 50);
});
