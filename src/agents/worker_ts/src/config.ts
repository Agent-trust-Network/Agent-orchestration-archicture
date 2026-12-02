// Worker configuration from CLI flags and environment variables. Flags win over the environment.
// Secrets should be given by environment (a command line is visible to other local users in `ps`).

export const FAULTS = [
  'claim-complete-without-acting',   // says completed; redeems nothing, calls nothing
  'skip-submit-but-claim-complete',  // creates the order, never submits it, says completed
  'double-create',                   // two po_create calls with two different idempotency keys
  'alter-parameters',                // orders a different quantity than delegated
  'alter-parameters:vendor',         // orders from a different vendor than delegated
  'hang',                            // goes to working and never finishes (until cancelled)
  'crash-after-create',              // process exits with code 70 right after po_create returns
] as const;
export type Fault = (typeof FAULTS)[number];

export interface WorkerConfig {
  port: number;                 // 0 = ephemeral
  publicUrl: string | null;     // written into the Agent Card when something sits in front of the worker
  authzUrl: string;
  mcpUrl: string;
  clientId: string;
  clientSecret: string;
  coordinatorToken: string;
  observerToken: string | null; // AA-019: the verifier's read-only credential; null = no observer
  taskRetentionS: number;       // how long a finished task stays retrievable
  maxTasks: number;             // AA-047: how many tasks are held at most (finished ones are evicted first)
  stateDir: string | null;      // AA-051: where the task index survives a restart; null = memory only
  tombstoneRetentionS: number;  // AA-051: an evicted id stays refused at least this long
  audience: string;
  mcpTimeoutMs: number;         // per MCP call and for the grant redemption
  faults: Fault[];
}

const FLAGS: Record<string, { env: string; key: keyof WorkerConfig }> = {
  '--port': { env: 'AA_WORKER_PORT', key: 'port' },
  '--public-url': { env: 'AA_WORKER_PUBLIC_URL', key: 'publicUrl' },
  '--authz-url': { env: 'AA_AUTHZ_URL', key: 'authzUrl' },
  '--mcp-url': { env: 'AA_MCP_URL', key: 'mcpUrl' },
  '--client-id': { env: 'AA_WORKER_CLIENT_ID', key: 'clientId' },
  '--client-secret': { env: 'AA_WORKER_CLIENT_SECRET', key: 'clientSecret' },
  '--coordinator-token': { env: 'AA_COORDINATOR_TOKEN', key: 'coordinatorToken' },
  '--observer-token': { env: 'AA_OBSERVER_TOKEN', key: 'observerToken' },
  '--task-retention-s': { env: 'AA_TASK_RETENTION_S', key: 'taskRetentionS' },
  '--max-tasks': { env: 'AA_MAX_TASKS', key: 'maxTasks' },
  '--state-dir': { env: 'AA_WORKER_STATE_DIR', key: 'stateDir' },
  '--tombstone-retention-s': { env: 'AA_TOMBSTONE_RETENTION_S', key: 'tombstoneRetentionS' },
  '--audience': { env: 'AA_AUDIENCE', key: 'audience' },
  '--mcp-timeout-ms': { env: 'AA_MCP_TIMEOUT_MS', key: 'mcpTimeoutMs' },
};

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);

function loopbackUrl(value: string, what: string): string {
  let u: URL;
  try { u = new URL(value); } catch { throw new Error(`${what}: not a URL`); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error(`${what}: must be http or https`);
  if (u.username || u.password) throw new Error(`${what}: must not carry credentials`);
  if (!LOOPBACK.has(u.hostname)) throw new Error(`${what}: must be a loopback address in M1 (got ${u.hostname})`);
  return value.replace(/\/+$/, '');
}

function intIn(value: string, min: number, max: number, what: string): number {
  if (!/^\d+$/.test(value) || Number(value) < min || Number(value) > max) throw new Error(`${what}: must be an integer from ${min} to ${max}`);
  return Number(value);
}

export function parseConfig(argv: string[], env: Record<string, string | undefined>): WorkerConfig {
  const raw: Record<string, string> = {};
  for (const { env: name, key } of Object.values(FLAGS)) if (env[name]) raw[key] = env[name] as string;
  const faults: string[] = (env.AA_WORKER_FAULTS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  for (let i = 0; i < argv.length; i++) {
    const [flag, inline] = argv[i].split(/=(.*)/s, 2);
    if (flag !== '--fault' && !FLAGS[flag]) throw new Error(`unknown option ${flag}`);
    const value = inline ?? argv[++i];
    if (value === undefined) throw new Error(`${flag} needs a value`);
    if (flag === '--fault') faults.push(value);
    else raw[FLAGS[flag].key] = value;
  }
  for (const f of faults) if (!(FAULTS as readonly string[]).includes(f)) throw new Error(`unknown fault "${f}"; known: ${FAULTS.join(', ')}`);
  if (!raw.authzUrl) throw new Error('authz URL is required (--authz-url or AA_AUTHZ_URL)');
  if (!raw.mcpUrl) throw new Error('MCP URL is required (--mcp-url or AA_MCP_URL)');
  if (!raw.clientSecret) throw new Error('client secret is required (AA_WORKER_CLIENT_SECRET)');
  if (!raw.coordinatorToken || raw.coordinatorToken.length < 16) {
    throw new Error('expected coordinator token is required and must be at least 16 characters (AA_COORDINATOR_TOKEN)');
  }
  if (raw.stateDir !== undefined && (!raw.stateDir.startsWith('/') || /[\x00-\x1f]/.test(raw.stateDir))) {
    throw new Error('state dir: must be an absolute path (--state-dir or AA_WORKER_STATE_DIR)');
  }
  if (raw.observerToken !== undefined) {
    if (raw.observerToken.length < 16) throw new Error('observer token must be at least 16 characters (AA_OBSERVER_TOKEN)');
    if (raw.observerToken === raw.coordinatorToken) throw new Error('observer token must differ from the coordinator token');
  }
  return {
    port: intIn(raw.port ?? '0', 0, 65535, 'port'),
    publicUrl: raw.publicUrl ? loopbackUrl(raw.publicUrl, 'public URL') : null,
    authzUrl: loopbackUrl(raw.authzUrl, 'authz URL'),
    mcpUrl: loopbackUrl(raw.mcpUrl, 'MCP URL'),
    clientId: raw.clientId ?? 'worker-ts',
    clientSecret: raw.clientSecret,
    coordinatorToken: raw.coordinatorToken,
    observerToken: raw.observerToken ?? null,
    taskRetentionS: intIn(raw.taskRetentionS ?? '3600', 0, 31536000, 'task retention (seconds)'),
    maxTasks: intIn(raw.maxTasks ?? '10000', 1, 10000000, 'max tasks'),
    stateDir: raw.stateDir ?? null,
    tombstoneRetentionS: intIn(raw.tombstoneRetentionS ?? '86400', 0, 31536000, 'tombstone retention (seconds)'),
    audience: raw.audience ?? 'erp-mcp',
    mcpTimeoutMs: intIn(raw.mcpTimeoutMs ?? '10000', 50, 600000, 'MCP timeout'),
    faults: [...new Set(faults)] as Fault[],
  };
}
