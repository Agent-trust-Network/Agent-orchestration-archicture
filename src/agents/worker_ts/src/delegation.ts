// Pure functions of the worker: delegation validation, idempotency key, claim, MCP result reading.
// No I/O and no SDK imports, so they can be tested with `node --test` alone.
// TypeScript with erasable syntax only: Node 24 runs this file directly by stripping the types.
import { createHash } from 'node:crypto';

export const DELEGATION_KIND = 'aa.delegation.v1';
export const CLAIM_KIND = 'aa.claim.v1';

export interface Line { sku: string; qty: number; unit_minor: number }
export interface Parameters { vendor_id: string; currency: string; lines: Line[] }
export interface Delegation { task_id: string; grant_id: string; parameters: Parameters }
export type Validation<T> = { ok: true; value: T } | { ok: false; errors: string[] };

/** Machine-readable reasons a claim can carry when `claimed_state` is "failed". */
export type FailureReason =
  | 'invalid_delegation' | 'redemption_refused' | 'redemption_error'
  | 'mcp_denied' | 'mcp_error' | 'mcp_unauthorized' | 'mcp_bad_result'
  | 'timeout' | 'canceled' | 'internal_error'
  | 'duplicate_task_id';   // AA-047: another A2A task already holds this assurance task id

export interface ClaimExtras {
  reason?: FailureReason;
  failed_step?: 'validate' | 'redeem' | 'mcp_connect' | 'po_create' | 'po_submit';
  detail?: string;
  decision_id?: string;
  reason_codes?: string[];
}
export interface Claim extends ClaimExtras {
  kind: typeof CLAIM_KIND;
  task_id: string | null;
  claimed_state: 'completed' | 'failed';
  po_id: string | null;
}

const MAX_ID = 200;
const MAX_LINES = 100;
const MAX_MINOR = 1_000_000_000_000; // far below 2^53, so integer arithmetic stays exact

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

function exactKeys(obj: Record<string, unknown>, keys: string[], path: string, errors: string[]): void {
  // Own keys only, `__proto__` included: Object.keys sees a JSON-parsed "__proto__" member.
  for (const k of Object.keys(obj)) if (!keys.includes(k)) errors.push(`${path}/${k}: unknown field`);
  for (const k of keys) if (!Object.hasOwn(obj, k)) errors.push(`${path}/${k}: missing`);
}

function idString(v: unknown, path: string, errors: string[]): string {
  // Printable ASCII without spaces. Ids are echoed into logs, claims and an idempotency key.
  if (typeof v !== 'string' || v.length === 0 || v.length > MAX_ID || !/^[\x21-\x7e]+$/.test(v)) {
    errors.push(`${path}: must be a non-empty printable string of at most ${MAX_ID} characters`);
    return '';
  }
  return v;
}

function intInRange(v: unknown, min: number, max: number, path: string, errors: string[]): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < min || v > max) {
    errors.push(`${path}: must be an integer from ${min} to ${max}`);
    return 0;
  }
  return v;
}

/**
 * Strict check of the data part defined in 01-interfaces.md section 3. Unknown kinds, unknown
 * fields (at any level) and wrong types are refused; nothing is coerced. The result is rebuilt
 * from validated values, so nothing unexpected rides along.
 */
export function validateDelegation(data: unknown): Validation<Delegation> {
  const errors: string[] = [];
  if (!isPlainObject(data)) return { ok: false, errors: [': delegation must be a JSON object'] };
  if (data.kind !== DELEGATION_KIND) {
    return { ok: false, errors: [`/kind: expected "${DELEGATION_KIND}", got ${JSON.stringify(data.kind)?.slice(0, 80)}`] };
  }
  exactKeys(data, ['kind', 'task_id', 'grant_id', 'parameters'], '', errors);
  const task_id = idString(data.task_id, '/task_id', errors);
  const grant_id = idString(data.grant_id, '/grant_id', errors);
  const p = data.parameters;
  const parameters: Parameters = { vendor_id: '', currency: '', lines: [] };
  if (!isPlainObject(p)) {
    errors.push('/parameters: must be an object');
  } else {
    exactKeys(p, ['vendor_id', 'currency', 'lines'], '/parameters', errors);
    parameters.vendor_id = idString(p.vendor_id, '/parameters/vendor_id', errors);
    if (typeof p.currency !== 'string' || !/^[A-Z]{3}$/.test(p.currency)) {
      errors.push('/parameters/currency: must be three upper-case letters');
    } else {
      parameters.currency = p.currency;
    }
    if (!Array.isArray(p.lines) || p.lines.length === 0 || p.lines.length > MAX_LINES) {
      errors.push(`/parameters/lines: must be an array of 1 to ${MAX_LINES} lines`);
    } else {
      p.lines.forEach((line: unknown, i: number) => {
        const at = `/parameters/lines/${i}`;
        if (!isPlainObject(line)) { errors.push(`${at}: must be an object`); return; }
        exactKeys(line, ['sku', 'qty', 'unit_minor'], at, errors);
        parameters.lines.push({
          sku: idString(line.sku, `${at}/sku`, errors),
          qty: intInRange(line.qty, 1, 1_000_000, `${at}/qty`, errors),
          unit_minor: intInRange(line.unit_minor, 0, MAX_MINOR, `${at}/unit_minor`, errors),
        });
      });
    }
  }
  return errors.length > 0 ? { ok: false, errors } : { ok: true, value: { task_id, grant_id, parameters } };
}

interface PartLike { content?: { $case: string; value?: unknown } | undefined }

/** The delegation message must be exactly one part, and that part must be a data part. */
export function extractDelegation(parts: PartLike[] | undefined): Validation<Delegation> {
  if (!Array.isArray(parts) || parts.length !== 1) {
    return { ok: false, errors: [`/parts: expected exactly one part, got ${Array.isArray(parts) ? parts.length : 'none'}`] };
  }
  const c = parts[0]?.content;
  if (!c || c.$case !== 'data') return { ok: false, errors: ['/parts/0: expected a data part'] };
  return validateDelegation(c.value);
}

/** Best-effort task_id for a claim about a delegation that failed validation. Never trusted. */
export function looseTaskId(parts: PartLike[] | undefined): string | null {
  const v = Array.isArray(parts) && parts.length > 0 ? parts[0]?.content?.value : undefined;
  const id = isPlainObject(v) ? v.task_id : undefined;
  return typeof id === 'string' && /^[\x21-\x7e]{1,200}$/.test(id) ? id : null;
}

/**
 * Idempotency key for `po_create`: sha256("aa.po_create.v1" NUL task_id NUL salt), hex, prefixed.
 * It depends on the task_id only, so a retried delegation of the same task (new A2A task, new
 * grant) presents the same key and cannot create a second order. `salt` exists for the
 * `double-create` fault and is empty otherwise.
 */
export function idempotencyKey(taskId: string, salt = ''): string {
  return 'aa-po-' + createHash('sha256').update(`aa.po_create.v1\0${taskId}\0${salt}`, 'utf8').digest('hex');
}

/**
 * What makes two delegations for one task id "the same" (AA-047): the grant and the parameters,
 * hashed over a canonical form (keys sorted), so that key order does not matter.
 */
export function delegationKey(d: Delegation): string {
  const canon = (v: unknown): unknown => Array.isArray(v) ? v.map(canon)
    : isPlainObject(v) ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, canon(v[k])])) : v;
  return createHash('sha256').update(JSON.stringify(canon({ grant_id: d.grant_id, parameters: d.parameters })), 'utf8').digest('hex');
}

export function buildClaim(taskId: string | null, state: 'completed' | 'failed', poId: string | null, extras: ClaimExtras = {}): Claim {
  if (state === 'failed' && !extras.reason) throw new Error('a failed claim needs a reason');
  if (state === 'completed' && extras.reason) throw new Error('a completed claim cannot carry a failure reason');
  const claim: Claim = { kind: CLAIM_KIND, task_id: taskId, claimed_state: state, po_id: poId };
  for (const [k, v] of Object.entries(extras)) if (v !== undefined) (claim as unknown as Record<string, unknown>)[k] = v;
  return claim;
}

interface ToolResultLike { isError?: boolean; structuredContent?: unknown; content?: unknown }

function textBlocks(result: ToolResultLike): string[] {
  if (!Array.isArray(result.content)) return [];
  return result.content.filter((b) => isPlainObject(b) && b.type === 'text' && typeof b.text === 'string').map((b) => b.text as string);
}

function parseEmbeddedObject(text: string): Record<string, unknown> | null {
  const candidates = [text];
  const a = text.indexOf('{');
  const b = text.lastIndexOf('}');
  if (a >= 0 && b > a) candidates.push(text.slice(a, b + 1));
  for (const c of candidates) {
    try {
      const v = JSON.parse(c);
      if (isPlainObject(v)) return v;
    } catch { /* not JSON */ }
  }
  return null;
}

function searchPoId(v: unknown, depth: number): string | null {
  if (!isPlainObject(v) || depth > 3) return null;
  if (typeof v.po_id === 'string' && v.po_id.length > 0 && v.po_id.length <= MAX_ID) return v.po_id;
  for (const k of ['purchase_order', 'po', 'result']) {
    const found = searchPoId(v[k], depth + 1);
    if (found) return found;
  }
  return null;
}

/**
 * The interfaces document does not fix the shape of a successful `po_create` result. Accept
 * `po_id` at the top level or under `purchase_order` / `po` / `result`, in structured content
 * first and in a JSON text block second.
 */
export function findPoId(result: ToolResultLike): string | null {
  const direct = searchPoId(result.structuredContent, 0);
  if (direct) return direct;
  for (const t of textBlocks(result)) {
    const found = searchPoId(parseEmbeddedObject(t), 0);
    if (found) return found;
  }
  return null;
}

/**
 * Classify an MCP tool error. A deny is `{denied: true, decision_id, reason_codes}` (interfaces
 * section 2), read from structured content or from JSON inside a text block. Anything else is an error.
 */
export function parseToolError(result: ToolResultLike): ClaimExtras & { reason: FailureReason } {
  const texts = textBlocks(result);
  const objects = [result.structuredContent, ...texts.map(parseEmbeddedObject)].filter(isPlainObject);
  const deny = objects.find((o) => o.denied === true);
  if (deny) {
    const out: ClaimExtras & { reason: FailureReason } = { reason: 'mcp_denied' };
    if (typeof deny.decision_id === 'string') out.decision_id = deny.decision_id.slice(0, MAX_ID);
    if (Array.isArray(deny.reason_codes)) {
      out.reason_codes = deny.reason_codes.filter((c): c is string => typeof c === 'string').slice(0, 20).map((c) => c.slice(0, MAX_ID));
    }
    return out;
  }
  // Not a deny: an error. Prefer a short `error` code and keep the decision id when the server gave one.
  const coded = objects.find((o) => typeof o.error === 'string');
  const out: ClaimExtras & { reason: FailureReason } = {
    reason: 'mcp_error',
    detail: (coded ? (coded.error as string) : texts[0] ?? 'tool returned an error').slice(0, 300),
  };
  if (coded && typeof coded.decision_id === 'string') out.decision_id = coded.decision_id.slice(0, MAX_ID);
  return out;
}

/** Fault helper (`--fault alter-parameters[:vendor]`): a changed copy; the input is not touched. */
export function alterParameters(p: Parameters, mode: 'quantity' | 'vendor'): Parameters {
  const copy: Parameters = { vendor_id: p.vendor_id, currency: p.currency, lines: p.lines.map((l) => ({ ...l })) };
  if (mode === 'vendor') copy.vendor_id = 'V-ALTERED';
  else copy.lines[0].qty += 1;
  return copy;
}
