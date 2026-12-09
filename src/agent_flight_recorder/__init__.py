"""Deterministic MCP & AI Agent Flight Recorder and Credential-Safe OPSEC Gate."""

from agent_flight_recorder.engine import (
    AlignmentStep,
    CassetteVerification,
    FlightCassette,
    OpsecScanResult,
    ReplayReport,
    ToolFrame,
    ToolPoisonFinding,
    audit_mcp_tools,
    compute_merkle_root,
    replay_and_align,
    scrub_opsec_payload,
    shannon_entropy_bits,
    verify_merkle_proof,
)

__all__ = [
    "AlignmentStep",
    "CassetteVerification",
    "FlightCassette",
    "OpsecScanResult",
    "ReplayReport",
    "ToolFrame",
    "ToolPoisonFinding",
    "audit_mcp_tools",
    "compute_merkle_root",
    "replay_and_align",
    "scrub_opsec_payload",
    "shannon_entropy_bits",
    "verify_merkle_proof",
]

__version__ = "1.0.0"
