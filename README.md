# Kalyvor: Tamper Evident Execution Recorder and Deterministic Replay Engine for Agents

Author: **NAHIAN AKHTAR** · Systems Design, Protocol, ML and Applied AI Engineer (New York, USA) · [subvenyx.com](https://subvenyx.com/)

![Kalyvor Architecture Pipeline](assets/Kalyvor.png)

Tamper evident execution recorder, Lamport causal replay engine, MCP tool poisoning scanner, and operational security scrubber for Python 3.12 and Model Context Protocol (`MCP 2025-11-25`) workflows.

## Four Mathematical Guarantees

1. **Monotonic Lamport Logical Clocks**: Every invocation advances logical time and seals `(seq, lamport_clock, tool_name, schema_sha256, args_sha256, output_sha256, duration_us, prev_hash)` into a SHA 256 hash chain.
2. **Domain Separated Binary Merkle Root**: Leaf digests (`0x00` prefix) and interior nodes (`0x01` prefix) produce compact logarithmic inclusion proofs where flipping a single historical bit invalidates the cassette root immediately.
3. **Wagner Fischer Trace Alignment**: Offline replay computes exact dynamic programming edit distance between recorded production cassettes and candidate builds, isolating `ARG_DRIFT`, `SCHEMA_DRIFT`, `MISSING_CALL`, or `UNEXPECTED_CALL` in milliseconds with zero network access.
4. **Shannon Entropy and Zero Leak Scrubber**: Redacts local OS user paths, private LAN and CGNAT address ranges, wildcard port binds, tracking query parameters, hidden bidirectional Unicode overrides, and high entropy credentials.

## Quickstart

```bash
pip install -e .
kalyvor demo
kalyvor verify session.afr.jsonl
kalyvor replay session.afr.jsonl candidate_calls.json
```

## MCP Server Tools

| Tool Name | Read Only | Purpose |
| :--- | :--- | :--- |
| `afr_verify_cassette` | `true` | Verify Lamport clock order, SHA 256 frame hashes, and Merkle root integrity |
| `afr_replay_diff` | `true` | Align recorded cassette frames against candidate calls via Wagner Fischer DP |
| `afr_scrub_opsec` | `true` | Redact host paths, private or CGNAT IPs, wildcard binds, and high entropy secrets |
| `afr_audit_mcp_tools` | `true` | Detect bidirectional overrides and indirect prompt injection in `tools/list` |

## Verification Gate

```bash
ruff check src tests
ruff format --check src tests
mypy --strict src
pytest -q
```

## License

Apache License, Version 2.0. Copyright (c) 2026 Nahian Akhtar, Subvenyx Systems International.
