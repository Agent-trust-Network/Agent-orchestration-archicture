// Pure-function tests for the observer role (AA-019). Run from agents/worker_ts:  node --test test/observer.test.ts
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { parseConfig } from '../src/config.ts';
import { observerMayCall, RetainingTaskStore, TaskIndex } from '../src/observer.ts';

const env = { AA_WORKER_CLIENT_SECRET: 's', AA_COORDINATOR_TOKEN: 'coordinator-token-0001',
  AA_AUTHZ_URL: 'http://127.0.0.1:1', AA_MCP_URL: 'http://127.0.0.1:2/mcp' };

test('configuration: observer token and retention', () => {
  const c = parseConfig([], env);
  assert.equal(c.observerToken, null);
  assert.equal(c.taskRetentionS, 3600);
  assert.equal(parseConfig([], { ...env, AA_OBSERVER_TOKEN: 'observer-token-00001' }).observerToken, 'observer-token-00001');
  assert.equal(parseConfig(['--observer-token', 'observer-token-00002', '--task-retention-s', '5'], env).taskRetentionS, 5);
  assert.throws(() => parseConfig(['--observer-token', 'short'], env), /16 characters/);
  assert.throws(() => parseConfig(['--observer-token', 'coordinator-token-0001'], env), /differ/);
  assert.throws(() => parseConfig(['--task-retention-s', '-1'], env), /retention/);
});

test('the observer may call GetTask and nothing else', () => {
  const get = { jsonrpc: '2.0', id: 1, method: 'GetTask', params: { id: 'x' } };
  assert.equal(observerMayCall(get), true);
  for (const method of ['SendMessage', 'SendStreamingMessage', 'CancelTask', 'ListTasks', 'SubscribeToTask',
    'CreateTaskPushNotificationConfig', 'GetExtendedAgentCard', 'tasks/get', 'gettask', '', undefined, 7]) {
    assert.equal(observerMayCall({ ...get, method }), false, String(method));
  }
  for (const body of [[get], [get, { ...get, method: 'CancelTask' }], null, undefined, 'GetTask', 5, {}]) {
    assert.equal(observerMayCall(body), false, JSON.stringify(body));
  }
});

test('task index: lookup by the assurance task id, history in order, retention', () => {
  let now = 1_000_000;
  const index = new TaskIndex(10, () => now);
  index.created('a-1', 'ctx-1');
  index.state('a-1', 'TASK_STATE_SUBMITTED', '2026-11-17T10:00:00.000Z');
  assert.deepEqual(index.byTaskId('task-1'), []);            // not bound to an assurance task yet
  index.bind('a-1', 'task-1');
  index.state('a-1', 'TASK_STATE_WORKING', '2026-11-17T10:00:01.000Z');
  index.state('a-1', 'TASK_STATE_WORKING', '2026-11-17T10:00:01.500Z');   // a repeat is not a transition
  index.state('a-1', 'TASK_STATE_COMPLETED', '2026-11-17T10:00:02.000Z');
  index.created('a-2', 'ctx-2');
  index.bind('a-2', 'task-2');
  const got = index.byTaskId('task-1');
  assert.equal(got.length, 1);
  assert.deepEqual(got[0].state_history.map((s) => s.state), ['TASK_STATE_SUBMITTED', 'TASK_STATE_WORKING', 'TASK_STATE_COMPLETED']);
  assert.equal(got[0].a2a_task_id, 'a-1');
  assert.equal(index.expired('a-1'), false);
  now += 9_999;
  assert.equal(index.byTaskId('task-1').length, 1);
  now += 2;
  assert.equal(index.expired('a-1'), true);
  assert.deepEqual(index.byTaskId('task-1'), []);
  assert.equal(index.byTaskId('task-2').length, 1);          // not terminal: kept however old
});

test('task store: one scope for every caller, and tasks leave after the retention', async () => {
  let now = 0;
  const index = new TaskIndex(1, () => now);
  const store = new RetainingTaskStore(index);
  const ctx = (userName: string) => ({ user: { isAuthenticated: true, userName } }) as never;
  const task = (state: number) => ({ id: 'a-1', contextId: 'c', status: { state, timestamp: 't', message: undefined },
    artifacts: [], history: [], metadata: undefined }) as never;
  index.created('a-1', 'c');
  await store.save(task(1), ctx('coordinator-py'));
  assert.equal((await store.load('a-1', ctx('verifier-observer')))?.id, 'a-1');     // the observer sees the coordinator's task
  index.state('a-1', 'TASK_STATE_COMPLETED', 't');
  await store.save(task(3), ctx('coordinator-py'));
  const loaded = await store.load('a-1', ctx('coordinator-py'));
  assert.equal(loaded?.status?.state, 3);
  (loaded as { id: string }).id = 'changed';
  assert.equal((await store.load('a-1', ctx('coordinator-py')))?.id, 'a-1');        // a copy, not the stored object
  assert.equal((await store.list({ pageSize: 10 } as never, ctx('coordinator-py'))).tasks.length, 1);
  now += 1_001;
  assert.equal(await store.load('a-1', ctx('coordinator-py')), undefined);
  assert.equal((await store.list({ pageSize: 10 } as never, ctx('coordinator-py'))).tasks.length, 0);
});
