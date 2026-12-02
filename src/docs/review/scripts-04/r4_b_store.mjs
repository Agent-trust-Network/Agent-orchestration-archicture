// Round 4, part 2: the worker's own TaskIndex and RetainingTaskStore under 100,000 tasks.
// Imports the product classes unmodified (Node 24 strips the types). Prints one JSON line.
import { RetainingTaskStore, TaskIndex } from '../../../agents/worker_ts/src/observer.ts';

const N = 100_000;
const index = new TaskIndex(3600);
const store = new RetainingTaskStore(index);
const mem0 = process.memoryUsage().heapUsed;
const marks = {};
let t0 = performance.now();
const start = t0;
for (let i = 0; i < N; i++) {
  const id = `a2a-${i}`;
  // what executor.ts does for one delegation that fails at once (unknown grant): created, submitted, bind, failed
  index.created(id, `ctx-${i}`);
  index.state(id, 'TASK_STATE_SUBMITTED', new Date().toISOString());
  index.bind(id, i % 2 ? `task-${i}` : 'task-victim');
  await store.save({ id, contextId: `ctx-${i}`, status: { state: 5, timestamp: new Date().toISOString() }, artifacts: [], history: [] });
  index.state(id, 'TASK_STATE_FAILED', new Date().toISOString());
  if (i + 1 === 1000 || i + 1 === 10_000 || i + 1 === 50_000 || i + 1 === N) {
    marks[i + 1] = Math.round(performance.now() - start) / 1000;
  }
  if (performance.now() - start > 480_000) { marks.gave_up_at = i + 1; break; }
}
const created = Object.keys(marks).includes('gave_up_at') ? marks.gave_up_at : N;
t0 = performance.now();
const recs = index.byTaskId('task-1');
const lookupMs = performance.now() - t0;
t0 = performance.now();
await store.load('a2a-1');
const loadMs = performance.now() - t0;
t0 = performance.now();
const victim = index.byTaskId('task-victim').length;
const victimMs = performance.now() - t0;
// retention: an honest, finished task one second after the default retention (3600 s) has passed
let now = 1_000_000;
const idx2 = new TaskIndex(3600, () => now);
idx2.created('a', 'c'); idx2.bind('a', 'task-honest'); idx2.state('a', 'TASK_STATE_COMPLETED', 'x');
const before = idx2.byTaskId('task-honest').length;
now += 3_601_000;
const afterRetention = idx2.byTaskId('task-honest').length;
console.log(JSON.stringify({
  honest_task_found_within_retention: before, honest_task_found_3601_s_after_completion: afterRetention,
  tasks_created: created, create_seconds_at: marks, create_100k_s: marks[N] ?? null,
  lookup_ms_at_100k: Math.round(lookupMs * 10) / 10, get_task_ms_at_100k: Math.round(loadMs * 10) / 10,
  lookup_matches: recs.length, victim_matches: victim, victim_lookup_ms: Math.round(victimMs * 10) / 10,
  heap_mb: Math.round((process.memoryUsage().heapUsed - mem0) / 1e6),
}));
