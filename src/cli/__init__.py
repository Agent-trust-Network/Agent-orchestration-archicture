"""Developer-facing command for Agent Assurance (ticket AA-011).

    .venv/bin/python -m cli --help

Reuses the end-to-end runner in harness/e2e by importing it; nothing here starts a component
in any other way, evaluates a criterion, or renders the assurance report itself (that is the
verifier's `render_text`).
"""
