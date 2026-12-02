// Agent Assurance worker (AA-006): an A2A 1.0 server on @a2a-js/sdk, JSON-RPC binding, 127.0.0.1 only.
//
//   AA_WORKER_CLIENT_SECRET=... AA_COORDINATOR_TOKEN=... \
//   node src/main.ts --port 0 --authz-url http://127.0.0.1:PORT --mcp-url http://127.0.0.1:PORT/mcp
//
// Prints exactly one JSON line on stdout when it is listening: {"event":"ready","port":...}.
// Everything else (JSON lines, no secrets) goes to stderr.
import { createHash, timingSafeEqual } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';

import { A2A_PROTOCOL_VERSION, AGENT_CARD_PATH, AgentCard } from '@a2a-js/sdk';
import { DefaultRequestHandler } from '@a2a-js/sdk/server';
import { agentCardHandler, jsonRpcHandler } from '@a2a-js/sdk/server/express';
import express from 'express';
import type { NextFunction, Request, Response } from 'express';

import { MCP_REVISION } from './backends.ts';
import { parseConfig } from './config.ts';
import type { WorkerConfig } from './config.ts';
import { DELEGATION_KIND, CLAIM_KIND } from './delegation.ts';
import { DelegationExecutor } from './executor.ts';
import { OBSERVER_PRINCIPAL, observerMayCall, observerTasksHandler, RetainingTaskStore, TaskIndex } from './observer.ts';

const log = (event: string, fields: Record<string, unknown> = {}): void => {
  process.stderr.write(JSON.stringify({ at: new Date().toISOString(), event, ...fields }) + '\n');
};

/** Pluggable check of the caller's bearer token. Returns the caller's principal id, or null. */
export type TokenCheck = (token: string) => Promise<string | null>;

/**
 * M1 limit: static tokens, given at start: the coordinator's and, optionally, the read-only
 * observer's (AA-019). The authorization server interface has no client tokens for A2A yet; when
 * it does, replace this with an introspection call.
 */
export function staticTokenCheck(expected: string, principal = 'coordinator-py', observerToken: string | null = null): TokenCheck {
  const digest = (t: string) => createHash('sha256').update(t, 'utf8').digest();
  const want = digest(expected);
  const wantObserver = observerToken === null ? null : digest(observerToken);
  return async (token) => {
    const got = digest(token);
    if (timingSafeEqual(got, want)) return principal;
    if (wantObserver !== null && timingSafeEqual(got, wantObserver)) return OBSERVER_PRINCIPAL;
    return null;
  };
}

type Authed = Request & { aaPrincipal?: string };
const forbidden = (res: Response, error: string): void => { res.status(403).json({ error }); };

function bearerAuth(check: TokenCheck) {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const m = /^Bearer ([\x21-\x7e]+)$/.exec(req.headers.authorization ?? '');
    const principal = m ? await check(m[1]).catch(() => null) : null;
    if (!principal) {
      log('a2a_unauthorized', { path: req.path, had_header: Boolean(req.headers.authorization) });
      res.status(401).set('WWW-Authenticate', 'Bearer realm="aa-worker"').json({ error: 'unauthorized' });
      return;
    }
    (req as Request & { aaPrincipal?: string }).aaPrincipal = principal;
    next();
  };
}

function agentCard(url: string): AgentCard {
  return {
    name: 'AA worker (worker-ts)',
    description: 'Scripted purchase-order worker for Agent Assurance. No LLM. Takes one data part of kind ' +
      `${DELEGATION_KIND} and answers with an artifact of kind ${CLAIM_KIND}.`,
    version: '0.1.0',
    supportedInterfaces: [{ url, protocolBinding: 'JSONRPC', tenant: '', protocolVersion: A2A_PROTOCOL_VERSION }],
    provider: undefined, documentationUrl: '', iconUrl: '',
    capabilities: { streaming: true, pushNotifications: false, extensions: [], extendedAgentCard: false },
    securitySchemes: {
      bearer: { scheme: { $case: 'httpAuthSecurityScheme', value: { description: 'Coordinator bearer token', scheme: 'Bearer', bearerFormat: 'opaque' } } },
    },
    securityRequirements: [{ schemes: { bearer: { list: [] } } }],
    defaultInputModes: ['application/json'], defaultOutputModes: ['application/json'],
    skills: [{
      id: 'purchase-order', name: 'Create and submit a purchase order',
      description: 'Redeems the delegated grant, then calls po_create and po_submit on the ERP MCP server.',
      tags: ['erp', 'purchase-order'], examples: [], inputModes: ['application/json'], outputModes: ['application/json'], securityRequirements: [],
    }],
    signatures: [],
  } as AgentCard;
}

function main(): void {
  let cfg: WorkerConfig;
  try {
    cfg = parseConfig(process.argv.slice(2), process.env);
  } catch (e) {
    log('config_error', { error: (e as Error).message });
    process.exit(2);
  }
  if (cfg.faults.length > 0) log('faults_enabled', { faults: cfg.faults });

  const app = express();
  app.disable('x-powered-by');
  const server = app.listen(cfg.port, '127.0.0.1', async () => { // loopback only
    const port = (server.address() as AddressInfo).port;
    const url = cfg.publicUrl ?? `http://127.0.0.1:${port}`;
    // AA-051: with a state directory the task index survives a restart (ids only; tasks stay in memory)
    let index: TaskIndex;
    try {
      index = new TaskIndex(cfg.taskRetentionS, Date.now, { maxTasks: cfg.maxTasks, tombstoneRetentionS: cfg.tombstoneRetentionS,
        stateFile: cfg.stateDir === null ? null : join(cfg.stateDir, 'task-index.jsonl') });
    } catch (e) {
      log('state_error', { error: (e as Error).message.slice(0, 300) });
      process.exit(2);
    }
    const store = new RetainingTaskStore(index);
    const requestHandler = new DefaultRequestHandler(agentCard(url), store, new DelegationExecutor(cfg, log, index, store));
    // The card is public (it is how a client learns that a bearer token is needed); everything else is not.
    // SDK quirk (@a2a-js/sdk 1.3.0, read in source and seen on the wire): agentCardHandler sends
    // JSON.stringify of the in-memory card, so a oneof such as a security scheme goes out as
    // {"scheme": {"$case": ...}} instead of the A2A 1.0 JSON form. Hand it the proto JSON form.
    const cardJson = AgentCard.toJSON(await requestHandler.getAgentCard()) as AgentCard;
    app.use(`/${AGENT_CARD_PATH}`, agentCardHandler({ agentCardProvider: async () => cardJson }));
    app.use(bearerAuth(staticTokenCheck(cfg.coordinatorToken, 'coordinator-py', cfg.observerToken)));
    // AA-019. The observer role is read-only: the lookup below and a single JSON-RPC GetTask. It is
    // refused here, before the A2A handler sees the request, whatever else it asks for.
    app.get('/observer/tasks', (req, res, next) => {
      if ((req as Authed).aaPrincipal !== OBSERVER_PRINCIPAL) { forbidden(res, 'observer_only'); return; }
      next();
    }, observerTasksHandler(index));
    // Only the observer's request is parsed here; the coordinator's goes to the SDK handler untouched.
    const parseJson = express.json({ limit: '1mb' });
    app.use((req, res, next) => {
      if ((req as Authed).aaPrincipal !== OBSERVER_PRINCIPAL) { next(); return; }
      parseJson(req, res, (err?: unknown) => {
        if (err || req.method !== 'POST' || req.path !== '/' || !observerMayCall(req.body)) {
          log('observer_refused', { method: req.method, path: req.path, rpc: typeof req.body?.method === 'string' ? req.body.method.slice(0, 64) : null });
          forbidden(res, 'forbidden_for_observer');
          return;
        }
        next();
      });
    });
    app.use(jsonRpcHandler({
      requestHandler,
      userBuilder: async (req) => ({ isAuthenticated: true, userName: (req as Request & { aaPrincipal?: string }).aaPrincipal ?? 'unknown' }),
    }));
    process.stdout.write(JSON.stringify({
      event: 'ready', port, url, agent_card: `${url}/${AGENT_CARD_PATH}`, binding: 'JSONRPC',
      a2a_protocol_version: A2A_PROTOCOL_VERSION, mcp_revision: MCP_REVISION, faults: cfg.faults, pid: process.pid,
      observer: cfg.observerToken !== null, task_retention_s: cfg.taskRetentionS, max_tasks: cfg.maxTasks,
      state_dir: cfg.stateDir, tombstone_retention_s: cfg.tombstoneRetentionS,
    }) + '\n');
  });
  server.on('error', (e) => { log('listen_error', { error: (e as Error).message }); process.exit(1); });

  const stop = (signal: string) => {
    log('stopping', { signal });
    server.close(() => process.exit(0));
    server.closeAllConnections();
    setTimeout(() => process.exit(0), 1000).unref();
  };
  process.on('SIGTERM', () => stop('SIGTERM'));
  process.on('SIGINT', () => stop('SIGINT'));
  // A stray rejection from an aborted MCP request must not take the server down mid-task.
  process.on('unhandledRejection', (e) => log('unhandled_rejection', { error: String((e as Error)?.message ?? e).slice(0, 300) }));
}

main();
