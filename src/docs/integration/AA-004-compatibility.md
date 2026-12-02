# AA-004 Compatibility and dependency review

Reviewed and run on 2026-11-16 (local) on macOS arm64, Python 3.13.1, uv 0.13.6, Node 24.22.1, npm 11.19.1.
Owner: Integration Engineer. Status of every claim is one of: verified, contradicted, stale_inapplicable, not_establishable.
Each fact says whether it was **captured on the wire**, **read in source**, or is a **release-note or registry claim**.

## 1. Outcome

| Question | Answer |
|---|---|
| Worker language | **JavaScript/TypeScript** on `@a2a-js/sdk` 1.3.0. It interoperates with the Python SDK at A2A 1.0 in both directions, on JSON-RPC and HTTP+JSON, blocking and streaming (captured). The Go SDK was reviewed only and is not needed. |
| Policy engine | **Cedar through `cedarpy` 4.12.2, with conditions** (section 6). OPA 1.22.4 stays the documented fallback; it was reviewed, not installed. |
| MCP revision for M1 | **2026-07-28** (stateless). Python `mcp` 2.3.0 and `@modelcontextprotocol/client` 2.4.0 negotiated it on the wire. |
| Change to the ticket's package list | `@modelcontextprotocol/sdk` (1.32.2) is **rejected for M1**: its source stops at 2025-11-25. The same official repository publishes the v2 line as `@modelcontextprotocol/client`, which is what is pinned. |
| Needs a decision from the Lead | Whether `cedarpy` is acceptable given that its bundled Cedar engine (4.12.0) is inside the affected range of advisory GHSA-m84h-6f26-p3p7. My reading is yes for M1 under the conditions in section 6. |

## 2. Pinned versions

Python (`pyproject.toml`, `uv.lock`; 47 locked, 45 installed on this Mac; every one installs from a wheel, no source build):

| Direct dependency | Version | Released |
|---|---|---|
| `a2a-sdk[http-server]` | 1.3.0 | 2026-10-27 |
| `mcp` | 2.3.0 | 2026-10-02 |
| `cedarpy` | 4.12.2 | 2026-10-14 |
| `uvicorn` | 0.54.0 | 2026-09-25 |
| `httpx` | 0.28.1 | 2024-12-06 |

Node (`agents/worker_ts/package.json`, `package-lock.json`; 79 packages, none with an install script):

| Direct dependency | Version | Released |
|---|---|---|
| `@a2a-js/sdk` | 1.3.0 | 2026-09-29 |
| `@modelcontextprotocol/client` | 2.4.0 | 2026-10-23 |
| `express` | 5.3.0 | 2026-10-09 |

Both locks were resolved with a cut-off of 2026-11-02 (`[tool.uv] exclude-newer`, `npm --before`), so no release from the two weeks before the review could enter unreviewed. This is why the lock holds `httpx2` 2.16.0 and not 2.16.2, which was published on the review day.

TypeScript needs no compiler dependency: Node 24 runs `.ts` files directly by stripping types.

## 3. Dependency review (done before any install)

Sources: PyPI JSON API, npm registry API, the GitHub API for each source repository (licence, releases, published security advisories), and source files at the release tag. Typosquat check means the registry record points at the official repository and, where available, carries a build provenance attestation from that repository.

| Package | Publisher; official? | Licence | Latest; date | Protocol version (how known) | Install scripts; native code | Transitive deps | Advisories | Decision |
|---|---|---|---|---|---|---|---|---|
| `a2a-sdk` (PyPI) | Google LLC for the A2A project; repo `a2aproject/a2a-python`. Official. PyPI provenance attestation from that repo's `python-publish.yml` | Apache-2.0 | 1.3.0; 2026-10-27 | A2A 1.0 on JSON-RPC and HTTP+JSON, streaming by SSE (captured). 0.3 only through an opt-in compat flag (source: `enable_v0_3_compat`). gRPC not exercised | None; pure wheel | Core: httpx, pydantic, protobuf, google-api-core (which brings requests, google-auth, cryptography), json-rpc, packaging. `http-server` extra adds starlette, sse-starlette | Repo: 0 published. PyPI: none for 1.3.0 | **Adopt** as the coordinator SDK. Already used by the lab at this version |
| `mcp` (PyPI) | "Model Context Protocol a Series of LF Projects, LLC"; repo `modelcontextprotocol/python-sdk`. Official. Provenance from `publish-pypi.yml` | MIT | 2.3.0; 2026-10-02 | Source (`mcp_types/version.py`): 2024-11-05, 2025-03-26, 2025-06-18, 2025-11-25 by handshake; **2026-07-28** stateless. Both eras captured | None; pure wheel | `mcp-types` (same repo), `httpx2` and `httpcore2` (the `pydantic/httpx2` successor of httpx; named in the SDK's own source), starlette, sse-starlette, uvicorn, pydantic, jsonschema, pyjwt[crypto], opentelemetry-api, python-multipart, truststore | Repo: 12 published, all fixed at or before 2.2.0 (or on the 1.x line). 2.3.0 is outside every affected range | **Adopt** for the MCP server |
| `cedarpy` (PyPI) | k9 Security; repo `k9securityio/cedar-py`. **Not the Cedar project.** Listed in the Cedar project's own `cedar-policy/cedar-awesome`. PyPI record has no project URLs and **no provenance attestation**; its README links the repo | Apache-2.0 | 4.12.2; 2026-10-14 (repo last pushed 2026-11-02) | Cedar engine **4.12.0** (source `Cargo.lock`, and the SBOM inside the installed wheel) | None at install; **native** Rust extension wheel (PyO3), prebuilt for macOS arm64 / cp313 | 0 | Repo: 0. **Bundled engine is affected by GHSA-m84h-6f26-p3p7** (high; cedar-policy >= 4.3, < 4.13; memory exhaustion when parsing crafted policy text). No cedarpy release on a fixed engine exists yet | **Integrate**, behind the ADR-006 interface, with the conditions in section 6 |
| `uvicorn`, `starlette`, `httpx`, `pydantic` | Kludex / encode / pydantic maintainers; long-established projects | BSD-3 / BSD-3 / BSD-3 / MIT | 0.54.0, 1.10.0, 0.28.1, 2.14.2 as locked | n/a | None; pure wheels, except `pydantic-core` (native Rust wheel) | Counted above | None recorded by PyPI for the locked versions | **Adopt** (transitive, already in the lab except starlette's newer peers) |
| `@a2a-js/sdk` (npm) | `google-wombot` publishing for the A2A project; repo `a2aproject/a2a-js`. Official. npm provenance attestation, registry signature verified | Apache-2.0 | 1.3.0; 2026-09-29 | A2A 1.0 on JSON-RPC and HTTP+JSON, streaming by SSE (captured). 0.3 only through opt-in `legacyCompat` (source). gRPC not exercised | None | 1 runtime dep (`jose`). Server use needs `express` as a peer | Repo: 0. `npm audit`: 0 | **Adopt** as the worker SDK |
| `express` (npm) | OpenJS Foundation; repo `expressjs/express`. Trusted-publisher release | MIT | 5.3.0; 2026-10-09 | n/a | None | About 65 small packages; the bulk of the Node tree | Repo: 3, all fixed before 5.1.0. `npm audit`: 0 | **Adopt**, because the JS A2A SDK's only HTTP server adapters are Express handlers |
| `@modelcontextprotocol/client` (npm) | Anthropic maintainers; repo `modelcontextprotocol/typescript-sdk`. Official v2 line. Provenance attestation | Apache-2.0 | 2.4.0; 2026-10-23 | 2025-era handshake and **2026-07-28** (docs and release notes; both captured) | None | `@modelcontextprotocol/core`, zod, jose, eventsource, eventsource-parser, cross-spawn, pkce-challenge | Repo: 10 published; the ones naming `client` are fixed at or before 2.3.0 | **Adopt** as the worker's MCP client |
| `@modelcontextprotocol/sdk` (npm) | Same repo; the v1 line | MIT | 1.32.2; 2026-10-23 | Source at tag `1.32.2`: `LATEST_PROTOCOL_VERSION = '2025-11-25'`. **Does not implement 2026-07-28** (read in source, not run) | None | 17 direct, including express, hono, ajv, cors | Fixed at or before 1.32.0 | **Reject** for M1: wrong protocol era and a larger tree. Not installed |
| `github.com/a2aproject/a2a-go/v2` | A2A project. Official | Apache-2.0 | v2.8.0; 2026-11-06 | Release notes: sends `A2A-Version`, rejects unsupported versions (v2.7.0); gRPC, REST, JSON-RPC. **Not run** | n/a (Go module); needs Go 1.26 | grpc, protobuf, genproto, x/net and others | Repo: 0 | **Not needed.** Hold as the fallback; review again before any use |
| Open Policy Agent (binary) | CNCF project `open-policy-agent/opa` | Apache-2.0 | v1.22.4; 2026-11-12 | n/a | Single static binary, darwin arm64 build with a published `.sha256`. **Not downloaded** | 0 at runtime | Repo: 5 published; the two from 2026 are fixed in 1.20.1 and 1.21.3, so 1.22.4 is outside both ranges | **Integrate** as the fallback only. Not installed |
| `@cedar-policy/cedar-wasm` (npm) | Cedar project. Official. Provenance attestation | Apache-2.0 | 4.15.0; 2026-11-16 | Cedar engine 4.15.0, which is past the advisory | None; 13 MB WASM | 0 | Fixed | Not installed. Noted as the official route to a patched engine if `cedarpy` is refused (it would put the decision call in Node) |
| `cedar-python` (PyPI) | Sondera | Apache-2.0 | 0.1.4; 2026-01-20 | Engine version not checked | Native wheels | click, pydantic, pydantic-settings | none recorded | **Reject**: no release in ten months, pulls three dependencies for the same job |
| `cedar-policy` (PyPI) | A 2023 placeholder, version 0.0.1, source link `github.com/unknown/cedar-policy` | none stated | 0.0.1; 2023-07-03 | n/a | n/a | n/a | n/a | **Reject**: not a binding. Do not install by name |

Supporting evidence: `spikes/aa004/evidence/review-python-lock.txt` (every locked Python package with its release date, wheel kind and PyPI-recorded vulnerabilities: none), `spikes/aa004/evidence/review-npm-lock.txt` (`npm audit`: 0 vulnerabilities; 79 registry signatures verified, 11 provenance attestations; 0 install scripts).

## 4. What was observed on the wire

Every exchange went through `spikes/aa004/capture_proxy.py`, a standard-library TCP recorder, so the evidence is the bytes and not either SDK's account of them. Files are under `spikes/aa004/evidence/`. The single result table is `summary-a2a-mcp-cedar.json`; the run log is `full-run.txt` (34 checks, 34 pass).

### 4.1 A2A 1.0, both directions

| Client | Server | Binding | Mode | Result | Evidence |
|---|---|---|---|---|---|
| JS | Python | JSON-RPC | blocking | verified | `a2a-jsclient-pyserver-jsonrpc-nostream.wire.txt` |
| JS | Python | JSON-RPC | streaming (SSE) | verified | `a2a-jsclient-pyserver-jsonrpc-stream.wire.txt` |
| JS | Python | HTTP+JSON | blocking | verified | `a2a-jsclient-pyserver-httpjson-nostream.wire.txt` |
| JS | Python | HTTP+JSON | streaming (SSE) | verified | `a2a-jsclient-pyserver-httpjson-stream.wire.txt` |
| Python | JS | JSON-RPC | blocking | verified | `a2a-pyclient-jsserver-jsonrpc-nostream.wire.txt` |
| Python | JS | JSON-RPC | streaming (SSE) | verified | `a2a-pyclient-jsserver-jsonrpc-stream.wire.txt` |
| Python | JS | HTTP+JSON | blocking | verified | `a2a-pyclient-jsserver-httpjson-nostream.wire.txt` |
| Python | JS | HTTP+JSON | streaming (SSE) | verified | `a2a-pyclient-jsserver-httpjson-stream.wire.txt` |

"verified" means: the client raised no error, the final task state on the wire was `TASK_STATE_COMPLETED`, the artifact carried the server's greeting, and every POST carried `A2A-Version: 1.0`.

Wire facts (all captured):

- Both clients send the request header `A2A-Version: 1.0` on every call, including the Agent Card GET. **Neither server sends an `A2A-Version` response header.** The version is visible only on requests and in the card's `supportedInterfaces[].protocolVersion`.
- JSON-RPC method names are `SendMessage` and `SendStreamingMessage`, POSTed to the interface URL. HTTP+JSON uses `POST {base}/message:send` and `POST {base}/message:stream`.
- Requests are sent as `Content-Type: application/json` by both clients. Blocking HTTP+JSON responses come back as `application/a2a+json` from both servers. Streams are `text/event-stream` with `data:` lines; on JSON-RPC each line is a full JSON-RPC response envelope, on HTTP+JSON it is the bare `task` / `statusUpdate` / `artifactUpdate` object.
- A streaming send produced four events in both directions: task (SUBMITTED), statusUpdate (WORKING), artifactUpdate, statusUpdate (COMPLETED).
- Enums are proto JSON names on the wire (`ROLE_USER`, `TASK_STATE_COMPLETED`). Parts are flat: `{"text": "..."}`.

Negative checks (`a2a-negative-*server-version-header.wire.txt`), compat layers off:

| Request | Python server | JS server |
|---|---|---|
| JSON-RPC `SendMessage`, no `A2A-Version` | HTTP 200, JSON-RPC error `-32009`, reason `VERSION_NOT_SUPPORTED`, "version '0.3' is not supported" | same code and reason |
| `A2A-Version: 0.3` | `-32009` | `-32009` |
| `A2A-Version: 2.0` | `-32009` | `-32009` |
| `A2A-Version: 1.0` | task COMPLETED | task COMPLETED |
| HTTP+JSON `message:send`, no header | HTTP 400, `FAILED_PRECONDITION`, `VERSION_NOT_SUPPORTED` | HTTP 400, same |

So a missing header is treated as 0.3 by both SDKs and refused. An enforcement point or observer that forwards A2A calls must preserve or set `A2A-Version: 1.0`.

### 4.2 MCP, TypeScript client to Python server, Streamable HTTP

| Client mode | Negotiated version | How it was negotiated (captured) | Evidence |
|---|---|---|---|
| `auto` | **2026-07-28** | One `server/discover` POST; the server answered `supportedVersions: ["2026-07-28"]`. No `initialize`, no session | `mcp-tsclient-pyserver-auto.wire.txt` |
| `legacy` (this client's default when no mode is given) | **2025-11-25** | `initialize` handshake; the server issued `Mcp-Session-Id`, sent on every later request | `mcp-tsclient-pyserver-legacy.wire.txt` |

In both modes the client listed one tool (`add`) and called it; the result was 5.

Headers at 2026-07-28 (captured): `MCP-Protocol-Version: 2026-07-28` and `Mcp-Method: <method>` on every POST; `Mcp-Name: add` on `tools/call`; `Accept: application/json, text/event-stream`. Each request body also carries `_meta` with `io.modelcontextprotocol/protocolVersion`, `clientInfo` and `clientCapabilities`. Results carry `resultType: "complete"` and the server identity in `_meta`.

Negative checks (`mcp-negative-pyserver-headers.wire.txt`): a raw `tools/call` with all headers returns the result; without `Mcp-Method`, without `Mcp-Name`, or with an `Mcp-Name` that disagrees with the body, the Python server answers HTTP 400 with JSON-RPC error `-32020`. The server enforces that the routing headers match the body, so a gateway may route on them.

### 4.3 Cedar from Python

`spikes/aa004/py/cedar_policy_spike.py`, output in `evidence/cedar-policy.out`. One permit (worker may call `refund` when the tool is in the grant and the amount is within the grant limit) and one forbid (any call on a revoked grant).

| Case | Decision |
|---|---|
| worker, refund 80, limit 100 | Allow (reason `policy0`) |
| amount 250 over limit 100 | Deny |
| different principal | Deny (default deny) |
| tool not in the grant | Deny |
| grant revoked | Deny (forbid `policy1` overrides the permit) |
| grant missing from context | Deny, with two evaluation errors |

Versions: `cedarpy` 4.12.2; Cedar engine 4.12.0 (read from the SBOM shipped inside the installed wheel, and from `Cargo.lock` at the tag). The Cedar *language* version is not exposed by `cedarpy` and is **not_establishable** from this binding.

## 5. Reproduce

From the repository root. Nothing is installed globally.

```
UV_PYTHON_DOWNLOADS=never uv sync --locked
(cd agents/worker_ts && npm ci --ignore-scripts && npm audit signatures)
.venv/bin/python spikes/aa004/run_spikes.py          # all; or one of: a2a  mcp  cedar
```

The script starts each server and a recorder on 127.0.0.1 with ephemeral ports, runs the client, stops every process and checks that none of its ports is still listening (last line of the summary). Exit code 0 means every check passed.

First run, kept as required: `evidence/first-run-a2a.txt` shows 17 pass, 4 fail. The four failures were in my check, not on the wire: the JS SDK returns enums as numbers in memory (`state: 3`), and the check looked for the string name. The captured bytes of that same run already showed `TASK_STATE_COMPLETED`. The client spike now converts with `taskStateToJSON`. MCP (7 of 7) and Cedar (8 of 8) passed on their first run.

## 6. Conditions on `cedarpy`

1. Policy text is a constant or a file we wrote. It is never assembled from request data, grant fields, agent output or anything a caller controls; those go in `context` and entities only. This is what keeps GHSA-m84h-6f26-p3p7 unreachable: the fault is in the policy parser.
2. Parse once at start-up (`PolicySet.from_str`) and reuse the handle.
3. Treat a non-empty `diagnostics.errors` as a denial at the enforcement point. Observed: a policy that errors is skipped, and that includes `forbid` policies. A forbid that cannot evaluate does not forbid.
4. Keep the one-function interface from ADR-006 so OPA or `cedar-wasm` can replace it.
5. Move to a `cedarpy` built on Cedar 4.13 or later when one is published, with a fresh review.

Not done, on purpose: I did not try to reproduce the advisory on this machine. It allocates tens of gigabytes.

## 7. Notes for AA-006 and AA-008

Captured on the wire unless marked "source".

A2A

- The URLs in the Agent Card are where the client sends calls. If an enforcement point or recorder sits in front of an agent, the card must advertise the front address. The spikes do this with a `PUBLIC_URL` setting.
- Python server: build routes with `create_agent_card_routes`, `create_jsonrpc_routes(handler, '/')`, `create_rest_routes(handler, path_prefix=...)`. Bearer checks go in Starlette middleware (`AuthenticationMiddleware`, as the lab does) or a custom `ServerCallContextBuilder` passed as `context_builder=`; the executor then reads `context.call_context.user` and `context.call_context.state['headers']` (source).
- Python client: pass your own `httpx.AsyncClient` (default headers, event hooks) in `ClientConfig`, or use `AuthInterceptor` with a `CredentialService`, or any `ClientCallInterceptor` (source). To force a binding set `supported_protocol_bindings=[...]` and `use_client_preference=True`; an empty list means JSON-RPC only.
- JS server: Express only. `agentCardHandler`, `jsonRpcHandler`, `restHandler` from `@a2a-js/sdk/server/express`. Bearer checks are ordinary Express middleware placed before the handlers, plus a `UserBuilder` (`(req) => Promise<User>`) that hands the authenticated user to the executor; `UserBuilder.noAuthentication` is the open default (source). The spike mounts `restHandler` at `/rest` before the root `jsonRpcHandler`; the other order was not tried.
- JS client: per-call headers through `RequestOptions.serviceParameters` (for example `{ Authorization: 'Bearer ...' }`), `CallInterceptor` with `before`/`after`, or `createAuthenticatingFetchWithRetry` with an `AuthenticationHandler` that retries on 401/403 (source).
- JS types are generated from the proto: every field must be present (`tenant: ''`, `metadata: undefined`, `extensions: []`), parts are `{ content: { $case: 'text', value } }`, and enums are numbers in memory. Use `taskStateToJSON` / `roleToJSON` before logging or comparing with Python output.
- The JS server logs `VersionNotSupportedError` to stderr as "Unhandled error" while still returning the correct `-32009` response. It is noise, not a crash.
- Version errors on JSON-RPC arrive as HTTP 200 with an error body. Do not treat HTTP 200 as success.

MCP

- The TypeScript client defaults to the 2025 handshake. Ask for 2026-07-28 with `versionNegotiation: { mode: 'auto' }`, or `{ pin: '2026-07-28' }` to refuse any fallback. Read the outcome with `client.getNegotiatedProtocolVersion()` and `client.getProtocolEra()`.
- Python server: `MCPServer(name)`, `@server.tool()`, `server.streamable_http_app(...)` served by uvicorn. The Host-header check (DNS-rebinding protection) is switched on automatically when `transport_security` is omitted and `host` is a loopback name; for any other `host` value it is off unless you pass `TransportSecuritySettings` yourself (source: `server/lowlevel/server.py`). The spike passes it explicitly with `allowed_hosts=['127.0.0.1:*']`.
- Bearer tokens: Python server takes `token_verifier=` (a `verify_token(token)` method returning an `AccessToken`) and `auth=AuthSettings(issuer_url=..., resource_server_url=..., required_scopes=..., validate_token_resource=...)`. Set `AccessToken.resource` and turn on `validate_token_resource` so a token issued for another service is refused (source; this is the fix for GHSA-w4fh-qvv9-3v23). TypeScript client: `new StreamableHTTPClientTransport(url, { authProvider: { token: async () => '...' } })` (source). **None of the auth hooks was exercised in this spike.**
- At 2026-07-28 there is no session id. Anything that correlated calls by `Mcp-Session-Id` must use its own identifier, for example in `_meta`.
- The Python `mcp` package uses `httpx2`; `a2a-sdk` uses `httpx` 0.28. Both are installed. Hooks written for one client do not apply to the other.

## 8. Research claims checked (M1 research, sections 1.7, 2 and 7)

| Claim in the research | Status | Basis |
|---|---|---|
| Python `a2a-sdk` 1.3.0 speaks A2A 1.0 on JSON-RPC and REST | verified | captured |
| JS `@a2a-js/sdk` 1.3.0 implements A2A 1.0 on JSON-RPC and HTTP+JSON | verified | captured |
| Both SDKs speak A2A 1.0 over gRPC | not_establishable | not run; gRPC extras not installed |
| Both SDKs offer an opt-in 0.3 compat layer | verified in source, not run | flags `enable_v0_3_compat`, `legacyCompat` |
| "Which Python/TypeScript MCP SDK versions implement 2026-07-28" (listed as could not verify) | verified | Python `mcp` 2.3.0 and TS `@modelcontextprotocol/client` 2.4.0, captured. TS `@modelcontextprotocol/sdk` 1.32.2 does not (source) |
| Which frameworks can speak 2026-07-28, given their `mcp` version ceilings | not_establishable here | I did not determine which `mcp` 2.x release first added the stateless revision; 2.3.0 has it |
| Required `Mcp-Method` and `Mcp-Name` headers at 2026-07-28 | verified | captured, including the server's refusal when they are missing or wrong |
| `cedar-policy-cli` 4.15.0 is current | verified | GitHub release dated 2026-11-16 |
| OPA v1.22.4 is current | verified | GitHub release dated 2026-11-12 |

## 9. Not verified

- gRPC on either A2A SDK; the Go SDK in any form; OPA in any form.
- Any authentication hook. They are listed from source only.
- Signed Agent Cards, push notifications, task cancel, `ListTasks`, multi-turn tasks.
- The MCP direction Python client to TypeScript server (not in the ticket's test plan), and MCP over stdio.
- The Cedar language version, and whether a `cedarpy` on a fixed engine is planned.
- Linux or CI: every run was on macOS arm64. The native wheels (`cedarpy`, `pydantic-core`, `cryptography`, `rpds-py`, `cffi`) have Linux builds listed in the lock but were not run there.
- Registry advisory data is as of 2026-11-16. No independent vulnerability database was queried beyond PyPI, npm audit and each repository's published advisories.
