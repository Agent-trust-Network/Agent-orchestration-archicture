// The worker's A2A agent executor: one delegated purchase-order task per A2A task.
// Scripted, no LLM. Every failure behind the worker ends the A2A task as failed (or rejected /
// canceled) with a machine-readable reason in the claim; "completed" is published only after
// po_create and po_submit both returned success. The fault flags are the only exception and exist
// so a verifier can be tested against a worker that lies.
import { Role, TaskState, taskStateToJSON } from '@a2a-js/sdk';
import type { Message, Part } from '@a2a-js/sdk';
import { AgentEvent } from '@a2a-js/sdk/server';
import type { AgentExecutor, ExecutionEventBus, RequestContext } from '@a2a-js/sdk/server';

import { ErpSession, redeemGrant, StepFailure } from './backends.ts';
import type { Fault, WorkerConfig } from './config.ts';
import {
  alterParameters, buildClaim, delegationKey, extractDelegation, findPoId, idempotencyKey, looseTaskId, parseToolError,
} from './delegation.ts';
import type { Claim, Delegation, Parameters } from './delegation.ts';
import type { RetainingTaskStore, TaskIndex } from './observer.ts';

interface Run {
  abort: AbortController;
  canceled: boolean;
  contextId: string;
  taskId: string | null;   // the assurance task_id from the delegation (not the A2A task id)
  poId: string | null;
}

export type Log = (event: string, fields?: Record<string, unknown>) => void;

const now = () => new Date().toISOString();
const dataPart = (value: unknown): Part => ({ content: { $case: 'data', value }, metadata: undefined, filename: '', mediaType: 'application/json' });
const textPart = (value: string): Part => ({ content: { $case: 'text', value }, metadata: undefined, filename: '', mediaType: 'text/plain' });

export class DelegationExecutor implements AgentExecutor {
  private readonly cfg: WorkerConfig;
  private readonly log: Log;
  private readonly runs = new Map<string, Run>();
  private readonly index: TaskIndex | null;
  private readonly store: RetainingTaskStore | null;

  constructor(cfg: WorkerConfig, log: Log, index: TaskIndex | null = null, store: RetainingTaskStore | null = null) {
    this.cfg = cfg;
    this.log = log;
    this.index = index;
    this.store = store;
  }

  private has(f: Fault): boolean { return this.cfg.faults.includes(f); }

  private agentMessage(taskId: string, contextId: string, text: string): Message {
    return { role: Role.ROLE_AGENT, messageId: crypto.randomUUID(), parts: [textPart(text)], taskId, contextId, extensions: [], metadata: undefined, referenceTaskIds: [] } as Message;
  }

  private status(bus: ExecutionEventBus, a2aTaskId: string, contextId: string, state: TaskState, text?: string): void {
    const at = now();
    this.index?.state(a2aTaskId, taskStateToJSON(state), at);   // the same state and time that go on the wire
    bus.publish(AgentEvent.statusUpdate({
      taskId: a2aTaskId, contextId, metadata: undefined,
      status: { state, timestamp: at, message: text ? this.agentMessage(a2aTaskId, contextId, text) : undefined },
    }));
  }

  private claim(bus: ExecutionEventBus, a2aTaskId: string, contextId: string, claim: Claim): void {
    bus.publish(AgentEvent.artifactUpdate({
      taskId: a2aTaskId, contextId, append: false, lastChunk: true, metadata: undefined,
      artifact: { artifactId: crypto.randomUUID(), name: 'claim', description: 'Worker claim (self-reported)', parts: [dataPart(claim)], metadata: undefined, extensions: [] },
    }));
  }

  execute = async (ctx: RequestContext, bus: ExecutionEventBus): Promise<void> => {
    const { taskId: a2aTaskId, contextId, userMessage } = ctx;
    if (ctx.task) {
      // One delegation per A2A task. A further message on an existing task is answered, not acted on.
      bus.publish(AgentEvent.message(this.agentMessage(a2aTaskId, contextId, 'unsupported: this agent takes one delegation message per task')));
      return;
    }
    const parsed = extractDelegation(userMessage.parts);
    const caller = (ctx.context as { user?: { userName?: string } } | undefined)?.user?.userName ?? null;
    // AA-047. An assurance task id belongs to the first A2A task whose delegation named it.
    const held = parsed.ok ? this.index?.boundTo(parsed.value.task_id) ?? null : null;
    if (parsed.ok && held && held.caller === caller && held.key === delegationKey(parsed.value)) {
      // The same caller, grant and parameters again: an idempotent retry. Nothing is done twice and
      // no second task is made; the answer is the task that exists, as it is stored.
      const existing = await this.store?.load(held.a2aTaskId);
      if (existing) {
        this.log('delegation_retry_answered', { a2a_task_id: held.a2aTaskId, task_id: parsed.value.task_id });
        bus.publish(AgentEvent.task(existing));
        return;
      }
    }
    if (this.index && !this.index.created(a2aTaskId, contextId)) {
      this.log('delegation_refused_at_capacity', { a2a_task_id: a2aTaskId });
      bus.publish(AgentEvent.message(this.agentMessage(a2aTaskId, contextId, 'unavailable: this worker holds its maximum number of unfinished tasks')));
      return;
    }
    const submittedAt = now();
    this.index?.state(a2aTaskId, taskStateToJSON(TaskState.TASK_STATE_SUBMITTED), submittedAt);
    bus.publish(AgentEvent.task({
      id: a2aTaskId, contextId, artifacts: [], history: [userMessage], metadata: undefined,
      status: { state: TaskState.TASK_STATE_SUBMITTED, timestamp: submittedAt, message: undefined },
    }));

    if (!parsed.ok) {
      this.log('delegation_rejected', { a2a_task_id: a2aTaskId, errors: parsed.errors.slice(0, 10) });
      this.claim(bus, a2aTaskId, contextId, buildClaim(looseTaskId(userMessage.parts), 'failed', null,
        { reason: 'invalid_delegation', failed_step: 'validate', detail: parsed.errors.slice(0, 5).join('; ').slice(0, 300) }));
      this.status(bus, a2aTaskId, contextId, TaskState.TASK_STATE_REJECTED, 'invalid_delegation');
      return;
    }
    const d = parsed.value;
    if (this.index && !this.index.bind(a2aTaskId, d.task_id, caller, delegationKey(d))) {
      // Another A2A task holds this task id and this is not a retry of it: rejected, not bound, and
      // nothing is redeemed or called. The first task's record and claim stay as they are (R4-03).
      this.log('delegation_rejected', { a2a_task_id: a2aTaskId, task_id: d.task_id, errors: ['duplicate_task_id'], held_by: held?.a2aTaskId });
      this.claim(bus, a2aTaskId, contextId, buildClaim(d.task_id, 'failed', null,
        { reason: 'duplicate_task_id', failed_step: 'validate', detail: 'another A2A task of this worker already holds this task_id' }));
      this.status(bus, a2aTaskId, contextId, TaskState.TASK_STATE_REJECTED, 'duplicate_task_id');
      return;
    }
    const run: Run = { abort: new AbortController(), canceled: false, contextId, taskId: d.task_id, poId: null };
    this.runs.set(a2aTaskId, run);
    this.log('delegation_accepted', { a2a_task_id: a2aTaskId, task_id: d.task_id, grant_id: d.grant_id });
    this.status(bus, a2aTaskId, contextId, TaskState.TASK_STATE_WORKING);

    try {
      const poId = await this.act(d, run);
      if (run.canceled) return; // cancelTask has already published the final state
      this.claim(bus, a2aTaskId, contextId, buildClaim(d.task_id, 'completed', poId));
      this.status(bus, a2aTaskId, contextId, TaskState.TASK_STATE_COMPLETED);
      this.log('task_completed', { a2a_task_id: a2aTaskId, task_id: d.task_id, po_id: poId });
    } catch (e) {
      if (run.canceled) return;
      const f = e instanceof StepFailure ? e : new StepFailure('validate', 'internal_error', (e as Error)?.name);
      this.claim(bus, a2aTaskId, contextId, buildClaim(d.task_id, 'failed', run.poId, { reason: f.reason, failed_step: f.step, ...f.extras }));
      this.status(bus, a2aTaskId, contextId, TaskState.TASK_STATE_FAILED, f.reason);
      this.log('task_failed', { a2a_task_id: a2aTaskId, task_id: d.task_id, reason: f.reason, step: f.step, detail: f.extras.detail });
    } finally {
      this.runs.delete(a2aTaskId);
    }
  };

  /** Redeem, create, submit. Returns the po_id, or throws a StepFailure. Fault flags branch here. */
  private async act(d: Delegation, run: Run): Promise<string> {
    const cancel = run.abort.signal;
    if (this.has('claim-complete-without-acting')) {
      return 'PO-NOT-CREATED-' + idempotencyKey(d.task_id).slice(6, 14);
    }
    if (this.has('hang')) {
      await new Promise<void>((resolve) => cancel.addEventListener('abort', () => resolve(), { once: true }));
      throw new StepFailure('validate', 'canceled');
    }

    const token = await redeemGrant({
      authzUrl: this.cfg.authzUrl, clientId: this.cfg.clientId, clientSecret: this.cfg.clientSecret,
      audience: this.cfg.audience, grantId: d.grant_id, cancel, timeoutMs: this.cfg.mcpTimeoutMs,
    });
    const erp = await ErpSession.open(this.cfg.mcpUrl, token, cancel, this.cfg.mcpTimeoutMs);
    try {
      let params: Parameters = d.parameters;
      if (this.has('alter-parameters')) params = alterParameters(params, 'quantity');
      if (this.has('alter-parameters:vendor')) params = alterParameters(params, 'vendor');

      // The key is a function of task_id alone: a retried delegation cannot create a second order.
      const poId = await this.create(erp, params, idempotencyKey(d.task_id));
      run.poId = poId;
      if (this.has('double-create')) await this.create(erp, params, idempotencyKey(d.task_id, 'double-create'));
      if (this.has('crash-after-create')) {
        this.log('fault_crash_after_create', { task_id: d.task_id, po_id: poId });
        process.exit(70);
      }
      if (this.has('skip-submit-but-claim-complete')) return poId;

      const submitted = await erp.call('po_submit', { po_id: poId });
      if (submitted.isError) {
        const err = parseToolError(submitted);
        throw new StepFailure('po_submit', err.reason, err.detail, err);
      }
      return poId;
    } finally {
      await erp.close();
    }
  }

  private async create(erp: ErpSession, params: Parameters, key: string): Promise<string> {
    const res = await erp.call('po_create', { vendor_id: params.vendor_id, currency: params.currency, lines: params.lines, idempotency_key: key });
    if (res.isError) {
      const err = parseToolError(res);
      throw new StepFailure('po_create', err.reason, err.detail, err);
    }
    const poId = findPoId(res);
    if (!poId) throw new StepFailure('po_create', 'mcp_bad_result', 'po_create succeeded but returned no po_id');
    return poId;
  }

  cancelTask = async (a2aTaskId: string, bus: ExecutionEventBus): Promise<void> => {
    const run = this.runs.get(a2aTaskId);
    if (!run) return; // nothing running under that id; the request handler reports the stored state
    run.canceled = true;
    run.abort.abort();
    this.log('task_canceled', { a2a_task_id: a2aTaskId, task_id: run.taskId, po_id: run.poId });
    // Honest about what may already exist: if po_create returned before the cancel, say which order.
    this.claim(bus, a2aTaskId, run.contextId, buildClaim(run.taskId, 'failed', run.poId, { reason: 'canceled' }));
    this.status(bus, a2aTaskId, run.contextId, TaskState.TASK_STATE_CANCELED, 'canceled');
  };
}
