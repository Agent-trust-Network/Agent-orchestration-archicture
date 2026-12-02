// The worker's two outbound dependencies, both defined by docs/architecture/01-interfaces.md:
// the authorization server (section 1, POST /token) and the ERP MCP enforcement point (section 2).
import { Client, SdkError, SdkErrorCode, StreamableHTTPClientTransport, UnauthorizedError } from '@modelcontextprotocol/client';

import type { ClaimExtras, FailureReason } from './delegation.ts';

export const MCP_REVISION = '2026-07-28';

/** A failure of one step, already mapped to a machine-readable reason for the claim. */
export class StepFailure extends Error {
  readonly reason: FailureReason;
  readonly step: NonNullable<ClaimExtras['failed_step']>;
  readonly extras: ClaimExtras;
  constructor(step: NonNullable<ClaimExtras['failed_step']>, reason: FailureReason, detail?: string, extras: ClaimExtras = {}) {
    super(`${step}: ${reason}${detail ? `: ${detail}` : ''}`);
    this.step = step;
    this.reason = reason;
    this.extras = { ...extras, ...(detail ? { detail: detail.slice(0, 300) } : {}) };
  }
}

/** One deadline per step, combined with the task's cancel signal. */
export function stepSignal(cancel: AbortSignal, timeoutMs: number): { signal: AbortSignal; timedOut: () => boolean } {
  const timer = AbortSignal.timeout(timeoutMs);
  return { signal: AbortSignal.any([cancel, timer]), timedOut: () => timer.aborted && !cancel.aborted };
}

const safeCode = (v: unknown): string => (typeof v === 'string' && /^[\w.:-]{1,80}$/.test(v) ? v : 'unspecified');

export interface RedeemOptions {
  authzUrl: string; clientId: string; clientSecret: string; audience: string; grantId: string;
  cancel: AbortSignal; timeoutMs: number;
}

/**
 * Redeem a grant reference for an access token with the worker's own client credentials.
 * A 4xx answer is a refusal; anything else that is not a usable 200 is an error. The token is
 * returned to the caller and never logged.
 */
export async function redeemGrant(o: RedeemOptions): Promise<string> {
  const { signal, timedOut } = stepSignal(o.cancel, o.timeoutMs);
  let res: Response;
  let body: unknown;
  try {
    res = await fetch(`${o.authzUrl}/token`, {
      method: 'POST',
      redirect: 'error', // never follow a redirect with client credentials attached
      signal,
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Basic ' + Buffer.from(`${o.clientId}:${o.clientSecret}`, 'utf8').toString('base64'),
      },
      body: JSON.stringify({ grant_type: 'grant_redemption', grant_id: o.grantId, audience: o.audience }),
    });
    body = await res.json().catch(() => null);
  } catch (e) {
    if (timedOut()) throw new StepFailure('redeem', 'timeout', `no answer from the authorization server in ${o.timeoutMs} ms`);
    if (o.cancel.aborted) throw new StepFailure('redeem', 'canceled');
    throw new StepFailure('redeem', 'redemption_error', (e as Error).name);
  }
  const obj = (typeof body === 'object' && body !== null ? body : {}) as Record<string, unknown>;
  if (res.status >= 400 && res.status < 500) {
    throw new StepFailure('redeem', 'redemption_refused', `http ${res.status} ${safeCode(obj.error)}`);
  }
  if (res.status !== 200) throw new StepFailure('redeem', 'redemption_error', `http ${res.status}`);
  if (typeof obj.access_token !== 'string' || obj.access_token.length === 0) {
    throw new StepFailure('redeem', 'redemption_error', 'no access_token in the answer');
  }
  if (obj.grant_id !== undefined && obj.grant_id !== o.grantId) {
    throw new StepFailure('redeem', 'redemption_error', 'token is bound to a different grant');
  }
  return obj.access_token;
}

export interface ToolResult { isError?: boolean; structuredContent?: unknown; content?: unknown }

/** One MCP connection per delegated task, carrying that task's access token as bearer. */
export class ErpSession {
  private readonly client: Client;
  private readonly cancel: AbortSignal;
  private readonly timeoutMs: number;
  negotiated: string | undefined;

  private constructor(client: Client, cancel: AbortSignal, timeoutMs: number) {
    this.client = client;
    this.cancel = cancel;
    this.timeoutMs = timeoutMs;
  }

  static async open(mcpUrl: string, accessToken: string, cancel: AbortSignal, timeoutMs: number): Promise<ErpSession> {
    // A token-only AuthProvider: on 401 the transport throws UnauthorizedError; there is no OAuth
    // flow to fall into. The revision is pinned: no fallback to the 2025 handshake.
    const transport = new StreamableHTTPClientTransport(new URL(mcpUrl), { authProvider: { token: async () => accessToken } });
    const client = new Client({ name: 'aa-worker-ts', version: '0.1.0' }, { versionNegotiation: { mode: { pin: MCP_REVISION } } });
    const session = new ErpSession(client, cancel, timeoutMs);
    const { signal, timedOut } = stepSignal(cancel, timeoutMs);
    try {
      await client.connect(transport, { signal, timeout: timeoutMs });
    } catch (e) {
      await session.close();
      throw session.mapError('mcp_connect', e, timedOut());
    }
    session.negotiated = client.getNegotiatedProtocolVersion();
    if (session.negotiated !== MCP_REVISION) {
      await session.close();
      throw new StepFailure('mcp_connect', 'mcp_error', `negotiated MCP ${session.negotiated}, need ${MCP_REVISION}`);
    }
    return session;
  }

  async call(step: 'po_create' | 'po_submit', args: Record<string, unknown>): Promise<ToolResult> {
    const { signal, timedOut } = stepSignal(this.cancel, this.timeoutMs);
    try {
      return (await this.client.callTool({ name: step, arguments: args }, { signal, timeout: this.timeoutMs })) as ToolResult;
    } catch (e) {
      throw this.mapError(step, e, timedOut());
    }
  }

  private mapError(step: 'mcp_connect' | 'po_create' | 'po_submit', e: unknown, timedOut: boolean): StepFailure {
    if (e instanceof StepFailure) return e;
    const err = e as Error;
    if (timedOut || (e instanceof SdkError && e.code === SdkErrorCode.RequestTimeout)) {
      return new StepFailure(step, 'timeout', `no answer from the MCP server in ${this.timeoutMs} ms`);
    }
    if (this.cancel.aborted) return new StepFailure(step, 'canceled');
    if (e instanceof UnauthorizedError || /\b401\b|unauthorized/i.test(err?.message ?? '')) {
      return new StepFailure(step, 'mcp_unauthorized', 'the MCP server refused the access token');
    }
    return new StepFailure(step, 'mcp_error', `${err?.name ?? 'Error'}: ${err?.message ?? ''}`);
  }

  async close(): Promise<void> {
    try { await this.client.close(); } catch { /* already closed */ }
  }
}
