---
title: AI & LLM Mirrors (llms.txt)
description: Deterministic offline Markdown mirrors, llms.txt index generation, and ADR-0006 anti-poisoning lint rules.
---

Per `ADR-0006` §4.6, this documentation portal compiles completely offline and emits deterministic plain-text artifacts alongside the human-readable HTML wiki.

## Generated Artifacts

Running `npm run build` inside `docs-site/` produces:

| Artifact | Path | Purpose |
| :--- | :--- | :--- |
| Static HTML wiki | `dist/**/*.html` | Human-readable wiki with offline Pagefind search |
| Per-page Markdown mirror | `dist/<slug>.md` | Stripped plain Markdown copy of every page (for example `/self-hosting/byor-docker.md`) |
| LLM index | `dist/llms.txt` | Sorted table of contents linking every `.md` mirror with its summary |
| Complete corpus | `dist/llms-full.txt` | Concatenated plain Markdown export of the entire wiki |

### Reproducibility Rules

`docs-site/scripts/generate-llms.mjs` enforces bit-for-bit reproducibility:

- Directory traversal is lexicographically sorted using a fixed section order (`overview`, `self-hosting`, `app`, `admin`, `developers`, `reference`).
- Line endings are normalized to Unix LF (`\n`).
- Zero build timestamps, hostnames, or dynamic dates are embedded in the output.

## Anti-Poisoning CI Lint

`docs-site/scripts/lint-docs.mjs` runs both **before** `astro build` (scanning `docs-site/content/**`) and **after** `generate-llms.mjs` (scanning `dist/**/*.md`, `dist/llms.txt`, and `dist/llms-full.txt`). It fails closed (exit code `1`) if any file contains:

| Rule ID | Blocked Pattern | Rationale |
| :--- | :--- | :--- |
| `NO_LATEST_TAG` | Mutable container `latest` tags | Operators must pin immutable `@sha256:` image digests |
| `NO_DISABLED_MEMBERSHIP` | Disabling `REQUIRE_RELAY_MEMBERSHIP` | Community relays must never advertise open unauthenticated write posture |
| `NO_DISABLED_NIP42` | Disabling `NIP42_ENFORCE_*` flags | Prevents unsafe copy-paste auth bypasses |
| `NO_WILDCARD_CORS` | Wildcard `Access-Control-Allow-Origin` | Enforces strict same-origin `/admin/` and isolated media origin |
| `NO_RAW_SCRIPT_TAG` | Raw HTML script tags inside Markdown | Zero inline script injection in docs content |
| `NO_REAL_NSEC` / `NO_PRIVATE_KEY_PEM` | Private key material | Secrets must always use `<REDACTED_SECRET>` placeholders |
| `NO_LOCAL_HOST_PATH` | Local workstation filesystem paths | Keeps generated `llms*.txt` clean and portable |

Run the lint standalone at any time:

```bash
cd docs-site
npm run lint:docs
```
