"""Command-line interface for agent-flight-recorder (afr)."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from agent_flight_recorder.engine import (
    FlightCassette,
    audit_mcp_tools,
    replay_and_align,
    scrub_opsec_payload,
)


def _cmd_demo() -> int:
    cassette = FlightCassette(session_id="trade-break-triage-001")
    cassette.record(
        "fetch_positions",
        {"book": "EQ-NY-04", "debug_path": "/home/alice/secrets/desk.cfg"},
        {"rows": 42, "status": "ok"},
        schema={"type": "object", "required": ["book"]},
        duration_us=410,
    )
    cassette.record(
        "reconcile_settlement",
        {"batch_id": "2026-11-29-A", "tolerance_cents": 0},
        {"unmatched": 0, "merkle_ok": True},
        schema={"type": "object", "required": ["batch_id"]},
        duration_us=285,
    )
    verification = cassette.verify()
    print(
        json.dumps(
            {
                "session_id": cassette.session_id,
                "frame_count": verification.frame_count,
                "merkle_root": verification.merkle_root,
                "valid": verification.valid,
                "scrubbed_first_arg": cassette.frames[0].args_canonical,
            },
            indent=2,
        )
    )
    return 0


def _cmd_verify(path: Path) -> int:
    cassette, declared_root = FlightCassette.from_jsonl(path.read_text(encoding="utf-8"))
    ver = cassette.verify(expected_merkle_root=declared_root)
    print(json.dumps(asdict(ver), indent=2))
    return 0 if ver.valid else 1


def _cmd_replay(cassette_path: Path, candidate_path: Path) -> int:
    cassette, declared_root = FlightCassette.from_jsonl(cassette_path.read_text(encoding="utf-8"))
    ver = cassette.verify(expected_merkle_root=declared_root)
    if not ver.valid:
        print(json.dumps({"valid_cassette": False, **asdict(ver)}, indent=2))
        return 2
    candidate_calls = json.loads(candidate_path.read_text(encoding="utf-8"))
    report = replay_and_align(cassette, list(candidate_calls))
    print(json.dumps(asdict(report), indent=2))
    return 0 if report.exact_match else 1


def _cmd_scrub(path: Path) -> int:
    data = json.loads(path.read_text(encoding="utf-8"))
    res = scrub_opsec_payload(data)
    print(json.dumps(asdict(res), indent=2))
    return 0


def _cmd_audit_tools(path: Path) -> int:
    tools = json.loads(path.read_text(encoding="utf-8"))
    findings = [asdict(f) for f in audit_mcp_tools(list(tools))]
    print(json.dumps({"clean": len(findings) == 0, "findings": findings}, indent=2))
    return 0 if not findings else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="afr", description="Deterministic MCP & AI agent flight recorder."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser(
        "demo", help="Run self-contained recording, OPSEC scrubbing, and Merkle seal demo."
    )

    p_ver = sub.add_parser(
        "verify",
        help="Verify hash chain, Lamport clocks, and Merkle root of a .afr.jsonl cassette.",
    )
    p_ver.add_argument("cassette", type=Path)

    p_rep = sub.add_parser(
        "replay",
        help="Deterministically align a recorded cassette against candidate tool calls JSON.",
    )
    p_rep.add_argument("cassette", type=Path)
    p_rep.add_argument("candidate", type=Path)

    p_scr = sub.add_parser(
        "scrub", help="Scan and scrub JSON payload for paths, private/CGNAT IPs, and secrets."
    )
    p_scr.add_argument("payload", type=Path)

    p_aud = sub.add_parser(
        "audit-tools", help="Inspect MCP tools JSON list for prompt poisoning or Unicode smuggling."
    )
    p_aud.add_argument("tools_json", type=Path)

    args = parser.parse_args(argv)
    if args.command == "demo":
        return _cmd_demo()
    if args.command == "verify":
        return _cmd_verify(args.cassette)
    if args.command == "replay":
        return _cmd_replay(args.cassette, args.candidate)
    if args.command == "scrub":
        return _cmd_scrub(args.payload)
    if args.command == "audit-tools":
        return _cmd_audit_tools(args.tools_json)
    return 1


if __name__ == "__main__":
    sys.exit(main())
