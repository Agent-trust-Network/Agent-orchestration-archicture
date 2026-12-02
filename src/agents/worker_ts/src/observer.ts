// The read-only observer role (AA-019): a second bearer credential, the verifier's, with which
// only the Agent Card, A2A GetTask and one documented non-A2A read are permitted.
//
//   GET /observer/tasks?task_id=<assurance task id>     Authorization: Bearer <observer token>
//   200 {"records": [{"task_id", "a2a_task_id", "context_id", "created_at",
//                     "state_history": [{"state": "TASK_STATE_...", "at": RFC 3339}, ...]}],
//        "evicted": [{"task_id", "a2a_task_id", "evicted_at",
//                     "reason": "retention_time" | "retention_count" | "unknown_before_restart"}],
//        "complete": bool, "as_of": RFC 3339}
//
// `records` holds at most one task: the first A2A task whose delegation named the id (AA-047).
//
// Why a read of our own: the verifier holds the assurance task_id (from the requester's intent)
// and must find the A2A task without asking the coordinator. A2A ListTasks filters on contextId,
// status and time only (@a2a-js/sdk 1.3.0, read in source), not on message content or metadata, and
// an A2A Task carries its current state but no history of states. Everything served here is the
// worker's own account of its task; the verifier treats it as that.
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

import type { Task } from '@a2a-js/sdk';
import type { TaskStore } from '@a2a-js/sdk/server';
import type { Request, Response } from 'express';

export const OBSERVER_PRINCIPAL = 'verifier-observer';
const TERMINAL = new Set(['TASK_STATE_COMPLETED', 'TASK_STATE_FAILED', 'TASK_STATE_CANCELED', 'TASK_STATE_REJECTED']);
const MAX_HISTORY = 64;

/** The one JSON-RPC request an observer may make: a single (not batched) GetTask. */
export function observerMayCall(body: unknown): boolean {
  return typeof body === 'object' && body !== null && !Array.isArray(body) && (body as { method?: unknown }).method === 'GetTask';
}

export interface StateEntry { state: string; at: string }
export interface IndexRecord { task_id: string; a2a_task_id: string; context_id: string; created_at: string; state_history: StateEntry[] }
export interface Eviction { task_id: string; a2a_task_id: string; evicted_at: string; reason: 'retention_time' | 'retention_count' | 'unknown_before_restart' }
export interface Binding { a2aTaskId: string; caller: string | null; key: string | null }
interface Entry {
  taskId: string | null; contextId: string; createdAt: string; states: StateEntry[]; terminalAtMs: number | null;
  caller: string | null; key: string | null;
}

export const DEFAULT_MAX_TASKS = 10_000;
export const DEFAULT_MAX_TOMBSTONES = 100_000;
export const DEFAULT_TOMBSTONE_RETENTION_S = 86_400;   // the authorization server's longest grant (MAX_GRANT_TTL_S)

export interface IndexLimits { maxTasks?: number; maxTombstones?: number; stateFile?: string | null; tombstoneRetentionS?: number }

/**
 * What the worker remembers about each A2A task besides the task itself: which assurance task it
 * belongs to and the states it went through (AA-019), bounded by time and by count (AA-047).
 *
 * Binding. An assurance task id is bound to ONE A2A task, the first whose delegation named it. A
 * later delegation that names the same id is not bound and cannot change what the lookup returns
 * (review R4-03).
 *
 * Retention. A task leaves `retentionS` seconds after it reached a terminal state. At most
 * `maxTasks` tasks are held: when one more arrives, finished tasks are evicted, the ones bound
 * to no assurance task first (rejected duplicates, invalid delegations), then the one that
 * finished longest ago. A task that has not finished is never evicted; if `maxTasks` tasks are
 * all still running, `created` answers false and the delegation is refused. What was evicted is
 * remembered by assurance task id (`maxTombstones`, oldest forgotten first), so a lookup can
 * say "evicted" instead of "no such task"; once a tombstone had to be forgotten, a lookup that
 * finds nothing is no longer complete.
 *
 * An id is never given to a second A2A task (AA-051, review R5-04): a tombstone is not cleared by a
 * later delegation naming the id (that delegation is rejected as a duplicate), and with a state
 * file (`--state-dir`) the index survives a restart. The file is append-only JSON lines holding
 * ids and times only (`{"t":"bind"|"evict", task_id, a2a_task_id, at_ms, reason?}`); at start it
 * is read, every id bound before the restart becomes a tombstone `unknown_before_restart` (the A2A
 * task itself was in memory and is gone), and the file is rewritten with the tombstones only. A
 * tombstone is kept at least `tombstoneRetentionS` (default 86,400 s, the longest grant the
 * authorization server issues) unless more than `maxTombstones` ids were evicted within it; a
 * tombstone forgotten either way makes a later lookup that finds nothing say `complete: false`,
 * and so does a state file with a line that cannot be read.
 *
 * Cost. Every operation is O(1) amortised (the earlier version swept every entry on every new
 * task: 100,000 tasks took 158 s, review R4-11): tasks finish in time order, so both retention
 * rules only ever look at the front of a queue.
 */
export class TaskIndex {
  private readonly entries = new Map<string, Entry>();
  private readonly byTask = new Map<string, string>();                  // assurance task id -> its one A2A task
  private readonly finishedBound = new Map<string, number>();           // a2a id -> terminal time, in finishing order
  private readonly finishedUnbound = new Map<string, number>();
  private readonly tombstones = new Map<string, Eviction & { atMs: number }>();   // by assurance task id, oldest first
  private forgotten = 0;
  private readonly retentionMs: number;
  private readonly nowMs: () => number;
  private readonly maxTasks: number;
  private readonly maxTombstones: number;
  private readonly tombstoneMs: number;
  private readonly stateFile: string | null;
  /** Writes to the state file that failed (the restart protection is then not whole). */
  persistErrors = 0;
  /** Called with the A2A id of every task that leaves (the store drops its copy). */
  onEvict: ((a2aTaskId: string) => void) | null = null;

  constructor(retentionS: number, nowMs: () => number = Date.now, limits: IndexLimits = {}) {
    this.retentionMs = retentionS * 1000;
    this.nowMs = nowMs;
    this.maxTasks = limits.maxTasks ?? DEFAULT_MAX_TASKS;
    this.maxTombstones = limits.maxTombstones ?? DEFAULT_MAX_TOMBSTONES;
    this.tombstoneMs = (limits.tombstoneRetentionS ?? DEFAULT_TOMBSTONE_RETENTION_S) * 1000;
    this.stateFile = limits.stateFile ?? null;
    if (this.stateFile !== null) this.restore(this.stateFile);
  }

  /** AA-051: what the index held before a restart becomes tombstones; the file is rewritten with them. */
  private restore(file: string): void {
    mkdirSync(dirname(file), { recursive: true });
    const last = new Map<string, { a2a: string; atMs: number; reason: Eviction['reason'] | null }>();
    if (existsSync(file)) {
      for (const line of readFileSync(file, 'utf8').split('\n')) {
        if (line.trim() === '') continue;
        let rec: { t?: unknown; task_id?: unknown; a2a_task_id?: unknown; at_ms?: unknown; reason?: unknown };
        try { rec = JSON.parse(line); } catch { this.forgotten += 1; continue; }
        const ok = typeof rec === 'object' && rec !== null && typeof rec.task_id === 'string' && typeof rec.a2a_task_id === 'string'
          && typeof rec.at_ms === 'number' && (rec.t === 'bind' || rec.t === 'evict');
        if (!ok) { this.forgotten += 1; continue; }
        const reason = rec.t === 'evict' && (rec.reason === 'retention_time' || rec.reason === 'retention_count' || rec.reason === 'unknown_before_restart')
          ? rec.reason : null;
        last.set(rec.task_id as string, { a2a: rec.a2a_task_id as string, atMs: rec.at_ms as number, reason });
      }
    }
    const now = this.nowMs();
    const rows = [...last.entries()].map(([taskId, v]) => ({ taskId, a2a: v.a2a, reason: v.reason ?? 'unknown_before_restart' as const,
      atMs: v.reason === null ? now : v.atMs }));
    rows.sort((a, b) => a.atMs - b.atMs);
    for (const r of rows) {
      if (now - r.atMs > this.tombstoneMs) { this.forgotten += 1; continue; }
      this.tombstones.set(r.taskId, { task_id: r.taskId, a2a_task_id: r.a2a, evicted_at: new Date(r.atMs).toISOString(), reason: r.reason, atMs: r.atMs });
    }
    while (this.tombstones.size > this.maxTombstones) {
      this.tombstones.delete(this.tombstones.keys().next().value as string);
      this.forgotten += 1;
    }
    // a later restart must not forget that something was lost: an unreadable marker line keeps `forgotten` > 0
    const lost = this.forgotten > 0 ? [JSON.stringify({ t: 'lost', n: this.forgotten }) + '\n'] : [];
    const lines = lost.concat([...this.tombstones.values()].map((t) => JSON.stringify({ t: 'evict', task_id: t.task_id, a2a_task_id: t.a2a_task_id, at_ms: t.atMs, reason: t.reason }) + '\n'));
    const tmp = file + '.tmp';
    writeFileSync(tmp, lines.join(''));
    renameSync(tmp, file);
    // a damaged line may have named any id: lookups that find nothing stay incomplete (`forgotten` > 0)
  }

  private persist(rec: Record<string, unknown>): void {
    if (this.stateFile === null) return;
    try { appendFileSync(this.stateFile, JSON.stringify(rec) + '\n'); } catch { this.persistErrors += 1; }
  }

  get size(): number { return this.entries.size; }

  has(a2aTaskId: string): boolean { return this.entries.has(a2aTaskId); }

  /** False when the worker holds `maxTasks` tasks and none of them has finished. */
  created(a2aTaskId: string, contextId: string): boolean {
    this.sweep();
    if (this.entries.has(a2aTaskId)) return true;
    while (this.entries.size >= this.maxTasks) {
      const victim = this.finishedUnbound.keys().next().value ?? this.finishedBound.keys().next().value;
      if (victim === undefined) return false;
      this.evict(victim, 'retention_count');
    }
    this.entries.set(a2aTaskId, { taskId: null, contextId, createdAt: new Date(this.nowMs()).toISOString(), states: [], terminalAtMs: null, caller: null, key: null });
    return true;
  }

  /** Binds the assurance task id to this A2A task. False (and nothing changes) if it is bound to another. */
  bind(a2aTaskId: string, taskId: string, caller: string | null = null, key: string | null = null): boolean {
    const e = this.entries.get(a2aTaskId);
    if (!e) return false;
    this.sweep();
    const holder = this.byTask.get(taskId);
    if (holder !== undefined && holder !== a2aTaskId) return false;
    if (e.taskId !== null && e.taskId !== taskId) return false;
    // AA-051 (R5-04): an id that was evicted, or held before a restart, is never given to another task
    if (holder === undefined && this.tombstones.has(taskId)) return false;
    const fresh = holder === undefined;
    e.taskId = taskId;
    e.caller = caller;
    e.key = key;
    this.byTask.set(taskId, a2aTaskId);
    if (fresh) this.persist({ t: 'bind', task_id: taskId, a2a_task_id: a2aTaskId, at_ms: this.nowMs() });
    if (this.finishedUnbound.has(a2aTaskId)) {
      this.finishedBound.set(a2aTaskId, this.finishedUnbound.get(a2aTaskId) as number);
      this.finishedUnbound.delete(a2aTaskId);
    }
    return true;
  }

  /** The A2A task an assurance task id is bound to, with who delegated it and the key of what was delegated. */
  boundTo(taskId: string): Binding | null {
    this.sweep();
    const id = this.byTask.get(taskId);
    const e = id === undefined ? undefined : this.entries.get(id);
    return e && id !== undefined ? { a2aTaskId: id, caller: e.caller, key: e.key } : null;
  }

  state(a2aTaskId: string, state: string, at: string): void {
    const e = this.entries.get(a2aTaskId);
    if (!e) return;
    if (e.states.length === 0 || e.states[e.states.length - 1].state !== state) {
      if (e.states.length < MAX_HISTORY) e.states.push({ state, at });
    }
    if (TERMINAL.has(state) && e.terminalAtMs === null) {
      e.terminalAtMs = this.nowMs();
      (e.taskId === null ? this.finishedUnbound : this.finishedBound).set(a2aTaskId, e.terminalAtMs);
    }
  }

  /** True once the task finished more than the retention ago, was evicted, or was never known. */
  expired(a2aTaskId: string): boolean {
    const e = this.entries.get(a2aTaskId);
    return !e || (e.terminalAtMs !== null && this.nowMs() - e.terminalAtMs > this.retentionMs);
  }

  private evict(a2aTaskId: string, reason: Eviction['reason']): void {
    const e = this.entries.get(a2aTaskId);
    if (!e) return;
    this.entries.delete(a2aTaskId);
    this.finishedBound.delete(a2aTaskId);
    this.finishedUnbound.delete(a2aTaskId);
    if (e.taskId !== null && this.byTask.get(e.taskId) === a2aTaskId) {
      this.byTask.delete(e.taskId);
      this.tombstones.delete(e.taskId);
      const atMs = this.nowMs();
      this.tombstones.set(e.taskId, { task_id: e.taskId, a2a_task_id: a2aTaskId, evicted_at: new Date(atMs).toISOString(), reason, atMs });
      this.persist({ t: 'evict', task_id: e.taskId, a2a_task_id: a2aTaskId, at_ms: atMs, reason });
      while (this.tombstones.size > this.maxTombstones) {
        this.tombstones.delete(this.tombstones.keys().next().value as string);
        this.forgotten += 1;
      }
    }
    this.onEvict?.(a2aTaskId);
  }

  /** Evicts what is past the time retention. Looks only at the front of the two queues. */
  sweep(): string[] {
    const gone: string[] = [];
    for (const queue of [this.finishedUnbound, this.finishedBound]) {
      for (const [id, at] of queue) {
        if (this.nowMs() - at <= this.retentionMs) break;
        gone.push(id);
      }
    }
    for (const id of gone) this.evict(id, 'retention_time');
    // tombstones past their floor (oldest first)
    for (const [taskId, t] of this.tombstones) {
      if (this.nowMs() - t.atMs <= this.tombstoneMs) break;
      this.tombstones.delete(taskId);
      this.forgotten += 1;
    }
    return gone;
  }

  byTaskId(taskId: string): IndexRecord[] {
    this.sweep();
    const id = this.byTask.get(taskId);
    const e = id === undefined ? undefined : this.entries.get(id);
    if (!e || id === undefined) return [];
    return [{ task_id: taskId, a2a_task_id: id, context_id: e.contextId, created_at: e.createdAt, state_history: e.states.map((s) => ({ ...s })) }];
  }

  /** The eviction the worker remembers for this assurance task id, if its task was evicted. */
  evictedFor(taskId: string): Eviction[] {
    this.sweep();
    const t = this.tombstones.get(taskId);
    return t ? [{ task_id: t.task_id, a2a_task_id: t.a2a_task_id, evicted_at: t.evicted_at, reason: t.reason }] : [];
  }

  /** False when nothing is held for the id and an eviction record had to be forgotten: it may have been this one. */
  lookupComplete(taskId: string): boolean {
    this.sweep();
    return this.byTask.has(taskId) || this.tombstones.has(taskId) || this.forgotten === 0;
  }
}

const TERMINAL_STATES = new Set<number>([3, 4, 5, 7]);   // completed, canceled, failed, rejected (TaskState, @a2a-js/sdk 1.3.0)
const RANK = (state: number | undefined): number => (state === undefined ? 0 : TERMINAL_STATES.has(state) ? 3 : state === 1 ? 1 : 2);
const ROLE_AGENT = 2;

/**
 * Task store with one scope and a retention. The SDK's InMemoryTaskStore keeps a bucket per
 * authenticated caller, so the observer could never load the coordinator's task, and it never
 * forgets a task. This worker has one client (the coordinator) and one read-only observer.
 *
 * A task's record only moves forward (AA-047), whatever the SDK is asked to save:
 *   - a task in a terminal state is final: no later save changes it;
 *   - a save whose state is behind the stored one (a stale snapshot) is ignored;
 *   - the history is the delegation message the task began with plus the worker's own status
 *     messages: a later user message is not added (this worker takes one delegation per task).
 * A task the index does not hold (never created through it, or evicted) is not kept.
 */
export class RetainingTaskStore implements TaskStore {
  private readonly tasks = new Map<string, Task>();
  private readonly index: TaskIndex;

  constructor(index: TaskIndex) {
    this.index = index;
    index.onEvict = (id) => { this.tasks.delete(id); };
  }

  get size(): number { return this.tasks.size; }

  async save(task: Task): Promise<void> {
    if (!this.index.has(task.id)) return;
    const cur = this.tasks.get(task.id);
    if (!cur) {
      this.tasks.set(task.id, structuredClone(task));
      return;
    }
    const curState = cur.status?.state as number | undefined;
    const newState = task.status?.state as number | undefined;
    if (RANK(curState) === 3 || RANK(newState) < RANK(curState)) return;
    const copy = structuredClone(task);
    const seen = new Set((cur.history ?? []).map((m) => m.messageId));
    const own = (copy.history ?? []).filter((m) => (m.role as number) === ROLE_AGENT && !seen.has(m.messageId));
    copy.history = [...structuredClone(cur.history ?? []), ...own];
    this.tasks.set(task.id, copy);
  }

  async load(taskId: string): Promise<Task | undefined> {
    this.index.sweep();
    const t = this.tasks.get(taskId);
    return t ? structuredClone(t) : undefined;
  }

  async list(params: { contextId?: string; status?: number; pageSize?: number; includeArtifacts?: boolean }) {
    this.index.sweep();
    let tasks = [...this.tasks.values()];
    if (params.contextId) tasks = tasks.filter((t) => t.contextId === params.contextId);
    if (params.status) tasks = tasks.filter((t) => t.status?.state === params.status);
    tasks.sort((a, b) => (b.status?.timestamp ?? '').localeCompare(a.status?.timestamp ?? '') || b.id.localeCompare(a.id));
    const pageSize = params.pageSize ?? 50;
    const page = tasks.slice(0, pageSize).map((t) => {
      const copy = structuredClone(t);
      if (!params.includeArtifacts) copy.artifacts = [];
      return copy;
    });
    // One page only: only the coordinator may list, and the store holds at most `maxTasks` tasks.
    return { tasks: page, nextPageToken: '', pageSize, totalSize: tasks.length };
  }
}

/** Express handler for GET /observer/tasks. The caller's role has been checked before it runs. */
export function observerTasksHandler(index: TaskIndex) {
  return (req: Request, res: Response): void => {
    const keys = Object.keys(req.query);
    const taskId = req.query.task_id;
    if (keys.length !== 1 || typeof taskId !== 'string' || taskId.length === 0 || taskId.length > 256 || /[\x00-\x1f\x7f]/.test(taskId)) {
      res.status(400).json({ error: 'bad_query' });
      return;
    }
    // AA-047: `evicted` names a task the worker held for this id and dropped (retention by time or by count).
    res.status(200).json({ records: index.byTaskId(taskId), evicted: index.evictedFor(taskId), complete: index.lookupComplete(taskId), as_of: new Date().toISOString() });
  };
}
