# Licence and permitted use

**Status of this file: a plain-language notice drafted with the package. It is not a legal agreement and has not
been reviewed by a lawyer. If you and the founder have signed a confidentiality agreement, that agreement governs.**

## What you may do

You have been given read access so that you can evaluate the engineering work and decide whether you want to be
involved. You may clone the repository to a machine you control, read it, and run the code and tests locally for that
purpose.

## What is not granted

- No open-source or other licence is granted. All rights in the Agent Assurance code and documents are reserved by
  the founder.
- Please do not redistribute, publish or copy the contents to another repository, and do not give access to anyone
  else. If someone else should see it, ask the founder to invite them.
- Please do not use the contents to build or advise on a competing product.
- Reviewing this package creates no obligation on either side. It is not an offer of employment, compensation,
  equity, title or partnership.
- You are not asked to write code or do unpaid implementation work. Comments and questions are all that is asked.

## Third-party software

This package contains **no third-party source code**. It contains lock files (`src/uv.lock`,
`src/agents/worker_ts/package-lock.json`) that name third-party packages; `scripts/setup.sh` downloads them from PyPI
and npm under their own licences.

Direct dependencies and their licences, as recorded in the project's dependency review
(`src/docs/integration/AA-004-compatibility.md`) and in the installed package metadata on 2026-12-02:

| Package | Version | Licence |
|---|---|---|
| `a2a-sdk` (Python) | 1.3.0 | Apache-2.0 |
| `mcp` (Python) | 2.3.0 | MIT |
| `cedarpy` | 4.12.2 | Apache-2.0 (per the dependency review; the wheel's metadata has no licence field, it ships a `LICENSE` file) |
| `uvicorn` | 0.54.0 | BSD-3-Clause |
| `httpx` | 0.28.1 | BSD-3-Clause |
| `@a2a-js/sdk` | 1.3.0 | Apache-2.0 |
| `@modelcontextprotocol/client` | 2.4.0 | Apache-2.0 |
| `express` | 5.3.0 | MIT |

Transitive dependencies, read from the installed metadata after `scripts/setup.sh` on 2026-12-02: 45 Python packages
under MIT, BSD, Apache-2.0, MPL-2.0 (`certifi`), PSF-2.0 (`typing_extensions`) and MIT-0; 79 npm packages under MIT
(69), ISC (6), Apache-2.0 (3) and BSD-3-Clause (1). No copyleft licence that would restrict this code was found in
that list. This was a metadata read, not a licence audit: no licence scanner has been run on the project (an open
item, see `docs/05_TECHNICAL_MATURITY.md`).

Protocols implemented against: A2A 1.0 and the Model Context Protocol, through their official SDKs. Cedar is used
through a third-party Python binding.

## Security note

Everything here is a local prototype that binds to `127.0.0.1`. The attack scripts under `src/docs/review/` target
this project's own simulators on loopback. Do not expose any of these services to a network.
