"""Zero-dependency MCP 2025-11-25 stdio JSON-RPC 2.0 server for agent-flight-recorder."""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from typing import Any

from agent_flight_recorder.engine import (
    FlightCassette,
    audit_mcp_tools,
    replay_and_align,
    scrub_opsec_payload,
)

PROTOCOL_VERSION = "2025-11-25"

TOOLS_MANIFEST: list[dict[str, Any]] = [
    {
        "name": "afr_verify_cassette",
        "description": (
            "Verify Lamport logical clocks, SHA-256 hash chain, "
            "and Merkle root of a JSONL flight cassette."
        ),
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {"cassette_jsonl": {"type": "string"}},
            "required": ["cassette_jsonl"],
            "additionalProperties": False,
        },
    },
    {
        "name": "afr_replay_diff",
        "description": (
            "Deterministically align a recorded cassette against "
            "candidate tool invocations via Wagner-Fischer DP."
        ),
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {
                "cassette_jsonl": {"type": "string"},
                "candidate_calls": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["cassette_jsonl", "candidate_calls"],
            "additionalProperties": False,
        },
    },
    {
        "name": "afr_scrub_opsec",
        "description": (
            "Scan and redact OS user paths, LAN/CGNAT IPs, "
            "wildcard binds, and high-entropy secrets."
        ),
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {"payload": {"type": "object"}},
            "required": ["payload"],
            "additionalProperties": False,
        },
    },
    {
        "name": "afr_audit_mcp_tools",
        "description": (
            "Detect hidden Unicode smuggling and indirect "
            "prompt-injection inside MCP tool metadata."
        ),
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True},
        "inputSchema": {
            "type": "object",
            "properties": {"tools": {"type": "array", "items": {"type": "object"}}},
            "required": ["tools"],
            "additionalProperties": False,
        },
    },
]


def handle_rpc(request: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single MCP JSON-RPC 2.0 message."""
    method = request.get("method")
    req_id = request.get("id")
    if req_id is None:
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "agent-flight-recorder", "version": "1.0.0"},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS_MANIFEST}}

    if method == "tools/call":
        params = request.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if name == "afr_verify_cassette":
                cassette, root = FlightCassette.from_jsonl(str(args["cassette_jsonl"]))
                out: Any = asdict(cassette.verify(expected_merkle_root=root))
            elif name == "afr_replay_diff":
                cassette, _ = FlightCassette.from_jsonl(str(args["cassette_jsonl"]))
                out = asdict(replay_and_align(cassette, list(args["candidate_calls"])))
            elif name == "afr_scrub_opsec":
                out = asdict(scrub_opsec_payload(dict(args["payload"])))
            elif name == "afr_audit_mcp_tools":
                findings = [asdict(f) for f in audit_mcp_tools(list(args["tools"]))]
                out = {"clean": len(findings) == 0, "findings": findings}
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(out)}],
                    "structuredContent": out,
                    "isError": False,
                },
            }
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32602, "message": str(exc)}}

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> int:
    for line in sys.stdin:
        s = line.strip()
        if not s:
            continue
        resp = handle_rpc(json.loads(s))
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
