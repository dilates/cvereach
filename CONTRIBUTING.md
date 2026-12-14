# Contributing

## Setup

```console
uv sync --extra dev
uv run pytest
uv run ruff check .
uv run mypy
```

## Ground rules

1. **Facts before narrative.** Anything that influences a verdict goes in `facts.json` with
   evidence. Reports are rendered from facts, never computed independently.
2. **Determinism.** Identical inputs must produce a byte-identical `facts.json`. Sort every
   collection you serialise. Add a test when you touch output.
3. **Fail closed.** Unknown formats, malformed JSON and missing symbols are explicit states,
   never silent guesses.
4. **No network.** Runtime is offline. If you add a fetcher, make it opt-in.

## Pull requests

- One concern per PR; include a test.
- Keep the public API typed (`from __future__ import annotations`, full annotations).
- Update `CHANGELOG.md` under `Unreleased`.
