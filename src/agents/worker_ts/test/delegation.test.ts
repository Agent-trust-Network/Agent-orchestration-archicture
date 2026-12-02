// Pure-function tests for the worker. Run from agents/worker_ts:  node --test test/delegation.test.ts
import assert from 'node:assert/strict';
import { test } from 'node:test';

import { parseConfig } from '../src/config.ts';
import {
  alterParameters, buildClaim, CLAIM_KIND, DELEGATION_KIND, extractDelegation, findPoId, idempotencyKey,
  parseToolError, validateDelegation,
} from '../src/delegation.ts';

const params = () => ({ vendor_id: 'V-100', currency: 'USD', lines: [{ sku: 'SKU-1', qty: 3, unit_minor: 15000 }] });
const good = () => ({ kind: DELEGATION_KIND, task_id: 'task-1', grant_id: 'grant-1', parameters: params() });

test('a well-formed delegation is accepted and returned as plain values', () => {
  const r = validateDelegation(good());
  assert.equal(r.ok, true);
  assert.deepEqual(r.ok && r.value, { task_id: 'task-1', grant_id: 'grant-1', parameters: params() });
});

test('numbers that arrive as integral floats are accepted', () => {
  const d = good();
  d.parameters.lines[0].qty = 3.0;
  assert.equal(validateDelegation(d).ok, true);
});

test('malformed delegations are refused with a path', () => {
  const line = params().lines[0];
  const bad: Record<string, unknown> = {
    'not an object': 'x',
    'null': null,
    'array': [good()],
    'unknown kind': { ...good(), kind: 'aa.delegation.v2' },
    'no kind': { task_id: 't', grant_id: 'g', parameters: params() },
    'extra top-level field': { ...good(), access_token: 'abc' },
    'missing grant_id': { kind: DELEGATION_KIND, task_id: 't', parameters: params() },
    'empty task_id': { ...good(), task_id: '' },
    'task_id not a string': { ...good(), task_id: 7 },
    'task_id with control character': { ...good(), task_id: 'a\nb' },
    'task_id too long': { ...good(), task_id: 'x'.repeat(300) },
    'parameters missing': { kind: DELEGATION_KIND, task_id: 't', grant_id: 'g' },
    'extra parameter': { ...good(), parameters: { ...params(), ship_to: 'x' } },
    'bad currency': { ...good(), parameters: { ...params(), currency: 'usd' } },
    'empty vendor': { ...good(), parameters: { ...params(), vendor_id: '' } },
    'no lines': { ...good(), parameters: { ...params(), lines: [] } },
    'lines not an array': { ...good(), parameters: { ...params(), lines: {} } },
    'zero qty': { ...good(), parameters: { ...params(), lines: [{ ...line, qty: 0 }] } },
    'negative qty': { ...good(), parameters: { ...params(), lines: [{ ...line, qty: -1 }] } },
    'fractional qty': { ...good(), parameters: { ...params(), lines: [{ ...line, qty: 1.5 }] } },
    'qty as string': { ...good(), parameters: { ...params(), lines: [{ ...line, qty: '3' }] } },
    'negative price': { ...good(), parameters: { ...params(), lines: [{ ...line, unit_minor: -5 }] } },
    'huge price': { ...good(), parameters: { ...params(), lines: [{ ...line, unit_minor: 2 ** 60 }] } },
    'extra line field': { ...good(), parameters: { ...params(), lines: [{ ...line, note: 'x' }] } },
    'line missing sku': { ...good(), parameters: { ...params(), lines: [{ qty: 1, unit_minor: 1 }] } },
  };
  for (const [name, value] of Object.entries(bad)) {
    const r = validateDelegation(value);
    assert.equal(r.ok, false, name);
    assert.ok(!r.ok && r.errors.length > 0 && r.errors.every((e) => typeof e === 'string'), name);
  }
});

test('prototype-polluting keys are refused, not copied', () => {
  const d = JSON.parse('{"kind":"aa.delegation.v1","task_id":"t","grant_id":"g","parameters":{"vendor_id":"V","currency":"USD","lines":[{"sku":"s","qty":1,"unit_minor":1}],"__proto__":{"x":1}}}');
  assert.equal(validateDelegation(d).ok, false);
});

test('extractDelegation wants exactly one data part', () => {
  const data = (value: unknown) => ({ content: { $case: 'data' as const, value }, metadata: undefined, filename: '', mediaType: '' });
  const text = { content: { $case: 'text' as const, value: 'hi' }, metadata: undefined, filename: '', mediaType: '' };
  assert.equal(extractDelegation([data(good())]).ok, true);
  assert.equal(extractDelegation([]).ok, false);
  assert.equal(extractDelegation([text]).ok, false);
  assert.equal(extractDelegation([data(good()), data(good())]).ok, false);
  assert.equal(extractDelegation([data(good()), text]).ok, false);
  assert.equal(extractDelegation(undefined).ok, false);
});

test('idempotency key is a deterministic function of task_id only', () => {
  const k = idempotencyKey('task-1');
  assert.match(k, /^aa-po-[0-9a-f]{64}$/);
  assert.equal(idempotencyKey('task-1'), k);
  assert.notEqual(idempotencyKey('task-2'), k);
  assert.notEqual(idempotencyKey('task-1', 'dup'), k);
  // fixed vector, so another implementation can check itself against this one:
  // sha256("aa.po_create.v1\0task-1\0")
  assert.equal(k, 'aa-po-406d30ce2331d589ff053ecd1d5c97965fde05f03ddb4580495dc2b8bacd013e');
});

test('claims have the interface shape', () => {
  assert.deepEqual(buildClaim('t', 'completed', 'PO-1'),
    { kind: CLAIM_KIND, task_id: 't', claimed_state: 'completed', po_id: 'PO-1' });
  assert.deepEqual(buildClaim('t', 'failed', null, { reason: 'mcp_denied', failed_step: 'po_create', reason_codes: ['x'] }),
    { kind: CLAIM_KIND, task_id: 't', claimed_state: 'failed', po_id: null, reason: 'mcp_denied', failed_step: 'po_create', reason_codes: ['x'] });
  assert.throws(() => buildClaim('t', 'failed', null));                  // a failure needs a reason
  assert.throws(() => buildClaim('t', 'completed', 'PO-1', { reason: 'x' }));
});

test('po_id is found in flat, nested and text results', () => {
  assert.equal(findPoId({ structuredContent: { po_id: 'PO-1' } }), 'PO-1');
  assert.equal(findPoId({ structuredContent: { purchase_order: { po_id: 'PO-2' } } }), 'PO-2');
  assert.equal(findPoId({ structuredContent: { result: { po_id: 'PO-3' } } }), 'PO-3');
  assert.equal(findPoId({ content: [{ type: 'text', text: '{"purchase_order":{"po_id":"PO-4"}}' }] }), 'PO-4');
  assert.equal(findPoId({ content: [{ type: 'text', text: 'created' }] }), null);
  assert.equal(findPoId({ structuredContent: { po_id: 7 } }), null);
  assert.equal(findPoId({}), null);
});

test('tool errors are classified as deny or error', () => {
  const deny = { denied: true, decision_id: 'dec-1', reason_codes: ['a', 'b'] };
  assert.deepEqual(parseToolError({ isError: true, structuredContent: deny }),
    { reason: 'mcp_denied', decision_id: 'dec-1', reason_codes: ['a', 'b'] });
  assert.deepEqual(parseToolError({ isError: true, content: [{ type: 'text', text: JSON.stringify(deny) }] }),
    { reason: 'mcp_denied', decision_id: 'dec-1', reason_codes: ['a', 'b'] });
  assert.deepEqual(parseToolError({ isError: true, content: [{ type: 'text', text: 'Error executing tool: ' + JSON.stringify(deny) }] }),
    { reason: 'mcp_denied', decision_id: 'dec-1', reason_codes: ['a', 'b'] });
  assert.deepEqual(parseToolError({ isError: true, structuredContent: { denied: true } }), { reason: 'mcp_denied' });
  assert.equal(parseToolError({ isError: true, content: [{ type: 'text', text: 'boom' }] }).reason, 'mcp_error');
  assert.equal(parseToolError({ isError: true, structuredContent: { denied: 'yes' } }).reason, 'mcp_error');
  assert.deepEqual(parseToolError({ isError: true, structuredContent: { denied: false, decision_id: 'dec-2', error: 'erp_unavailable' } }),
    { reason: 'mcp_error', detail: 'erp_unavailable', decision_id: 'dec-2' });
});

test('alterParameters changes what its mode says and leaves the input alone', () => {
  const p = params();
  const q = alterParameters(p, 'quantity');
  assert.notEqual(q.lines[0].qty, p.lines[0].qty);
  assert.equal(q.vendor_id, p.vendor_id);
  const v = alterParameters(p, 'vendor');
  assert.notEqual(v.vendor_id, p.vendor_id);
  assert.deepEqual(v.lines, p.lines);
  assert.deepEqual(p, params());
});

test('configuration: flags, environment, defaults, refusals', () => {
  const env = { AA_WORKER_CLIENT_ID: 'worker-ts', AA_WORKER_CLIENT_SECRET: 's', AA_COORDINATOR_TOKEN: 'coordinator-token-0001',
    AA_AUTHZ_URL: 'http://127.0.0.1:1', AA_MCP_URL: 'http://127.0.0.1:2/mcp' };
  const c = parseConfig([], env);
  assert.equal(c.port, 0);
  assert.deepEqual(c.faults, []);
  assert.equal(c.audience, 'erp-mcp');
  assert.equal(parseConfig(['--port', '8123', '--fault', 'hang', '--fault', 'alter-parameters:vendor'], env).port, 8123);
  assert.deepEqual(parseConfig(['--fault', 'hang', '--fault', 'double-create'], env).faults, ['hang', 'double-create']);
  assert.equal(parseConfig(['--authz-url', 'http://127.0.0.1:9'], env).authzUrl, 'http://127.0.0.1:9');
  assert.throws(() => parseConfig(['--fault', 'be-evil'], env), /unknown fault/);
  assert.throws(() => parseConfig(['--nonsense'], env), /unknown option/);
  assert.throws(() => parseConfig([], { ...env, AA_COORDINATOR_TOKEN: '' }), /coordinator token/);
  assert.throws(() => parseConfig([], { ...env, AA_WORKER_CLIENT_SECRET: undefined }), /client secret/);
  assert.throws(() => parseConfig(['--authz-url', 'http://example.com'], env), /loopback/);
  assert.throws(() => parseConfig(['--port', '99999'], env), /port/);
});
