"""Core Lamport hash-chain recorder, Wagner-Fischer trace aligner, and OPSEC scrubber."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize JSON with deterministic sorted keys and compact UTF-8 separators."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def sha256_hex(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def shannon_entropy_bits(token: str) -> float:
    """Compute exact Shannon entropy H(X) in bits per character."""
    if not token:
        return 0.0
    counts = Counter(token)
    total = len(token)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def compute_merkle_root(leaf_hashes: list[str]) -> str:
    """Compute binary SHA-256 Merkle root with domain separation for leaves and interior nodes."""
    if not leaf_hashes:
        return sha256_hex(b"AFR_EMPTY_TREE_V1")
    level = [sha256_hex(b"\x00" + bytes.fromhex(h)) for h in leaf_hashes]
    while len(level) > 1:
        next_level: list[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            combined = b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)
            next_level.append(sha256_hex(combined))
        level = next_level
    return level[0]


def build_merkle_proof(leaf_hashes: list[str], index: int) -> list[tuple[str, str]]:
    """Build (direction, sibling_hash_hex) Merkle inclusion proof for leaf at index."""
    if index < 0 or index >= len(leaf_hashes):
        raise IndexError("Leaf index out of range")
    level = [sha256_hex(b"\x00" + bytes.fromhex(h)) for h in leaf_hashes]
    proof: list[tuple[str, str]] = []
    pos = index
    while len(level) > 1:
        if pos % 2 == 0:
            sibling = level[pos + 1] if pos + 1 < len(level) else level[pos]
            proof.append(("R", sibling))
        else:
            sibling = level[pos - 1]
            proof.append(("L", sibling))
        next_level: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(sha256_hex(b"\x01" + bytes.fromhex(left) + bytes.fromhex(right)))
        level = next_level
        pos //= 2
    return proof


def verify_merkle_proof(frame_hash: str, proof: list[tuple[str, str]], expected_root: str) -> bool:
    """Verify a frame hash against expected_root using its inclusion proof."""
    current = sha256_hex(b"\x00" + bytes.fromhex(frame_hash))
    for direction, sibling in proof:
        if direction == "R":
            current = sha256_hex(b"\x01" + bytes.fromhex(current) + bytes.fromhex(sibling))
        elif direction == "L":
            current = sha256_hex(b"\x01" + bytes.fromhex(sibling) + bytes.fromhex(current))
        else:
            return False
    return current == expected_root


@dataclass(frozen=True)
class ToolFrame:
    """Immutable hash-chained agent tool invocation record."""

    seq: int
    lamport_clock: int
    tool_name: str
    schema_sha256: str
    args_canonical: dict[str, Any]
    args_sha256: str
    output_canonical: dict[str, Any]
    output_sha256: str
    duration_us: int
    prev_hash: str
    frame_hash: str

    def compute_expected_hash(self) -> str:
        envelope = {
            "seq": self.seq,
            "lamport_clock": self.lamport_clock,
            "tool_name": self.tool_name,
            "schema_sha256": self.schema_sha256,
            "args_sha256": self.args_sha256,
            "output_sha256": self.output_sha256,
            "duration_us": self.duration_us,
            "prev_hash": self.prev_hash,
        }
        return sha256_hex(canonical_json_bytes(envelope))


@dataclass(frozen=True)
class CassetteVerification:
    """Verification report for a recorded cassette."""

    valid: bool
    frame_count: int
    merkle_root: str
    first_tampered_seq: int | None
    reason: str


class FlightCassette:
    """Append-only deterministic recorder with Lamport logical clock and Merkle seal."""

    def __init__(self, session_id: str, scrub_on_record: bool = True) -> None:
        self.session_id = session_id
        self.scrub_on_record = scrub_on_record
        self._frames: list[ToolFrame] = []
        self._lamport: int = 0

    @property
    def frames(self) -> list[ToolFrame]:
        return list(self._frames)

    @property
    def merkle_root(self) -> str:
        return compute_merkle_root([f.frame_hash for f in self._frames])

    def record(
        self,
        tool_name: str,
        args: dict[str, Any],
        output: dict[str, Any],
        schema: dict[str, Any] | None = None,
        inbound_clock: int = 0,
        duration_us: int = 0,
    ) -> ToolFrame:
        """Append a tool invocation frame advancing the Lamport clock monotonically."""
        self._lamport = max(self._lamport, inbound_clock) + 1
        clean_args = scrub_opsec_payload(args).sanitized if self.scrub_on_record else args
        clean_out = scrub_opsec_payload(output).sanitized if self.scrub_on_record else output
        schema_hash = sha256_hex(canonical_json_bytes(schema or {}))
        args_hash = sha256_hex(canonical_json_bytes(clean_args))
        out_hash = sha256_hex(canonical_json_bytes(clean_out))
        prev_hash = self._frames[-1].frame_hash if self._frames else GENESIS_HASH
        seq = len(self._frames)
        envelope = {
            "seq": seq,
            "lamport_clock": self._lamport,
            "tool_name": tool_name,
            "schema_sha256": schema_hash,
            "args_sha256": args_hash,
            "output_sha256": out_hash,
            "duration_us": max(0, duration_us),
            "prev_hash": prev_hash,
        }
        frame = ToolFrame(
            seq=seq,
            lamport_clock=self._lamport,
            tool_name=tool_name,
            schema_sha256=schema_hash,
            args_canonical=clean_args,
            args_sha256=args_hash,
            output_canonical=clean_out,
            output_sha256=out_hash,
            duration_us=max(0, duration_us),
            prev_hash=prev_hash,
            frame_hash=sha256_hex(canonical_json_bytes(envelope)),
        )
        self._frames.append(frame)
        return frame

    def verify(self, expected_merkle_root: str | None = None) -> CassetteVerification:
        """Verify monotonic Lamport clocks, hash chain continuity, and Merkle root."""
        prev_hash = GENESIS_HASH
        prev_clock = 0
        for idx, frame in enumerate(self._frames):
            if frame.seq != idx:
                return CassetteVerification(
                    False, len(self._frames), self.merkle_root, idx, "SEQUENCE_GAP"
                )
            if frame.lamport_clock <= prev_clock:
                return CassetteVerification(
                    False, len(self._frames), self.merkle_root, idx, "LAMPORT_REGRESSION"
                )
            if frame.prev_hash != prev_hash:
                return CassetteVerification(
                    False, len(self._frames), self.merkle_root, idx, "PREV_HASH_BROKEN"
                )
            if sha256_hex(canonical_json_bytes(frame.args_canonical)) != frame.args_sha256:
                return CassetteVerification(
                    False, len(self._frames), self.merkle_root, idx, "ARGS_DIGEST_TAMPERED"
                )
            if sha256_hex(canonical_json_bytes(frame.output_canonical)) != frame.output_sha256:
                return CassetteVerification(
                    False, len(self._frames), self.merkle_root, idx, "OUTPUT_DIGEST_TAMPERED"
                )
            if frame.compute_expected_hash() != frame.frame_hash:
                return CassetteVerification(
                    False, len(self._frames), self.merkle_root, idx, "FRAME_HASH_TAMPERED"
                )
            prev_hash = frame.frame_hash
            prev_clock = frame.lamport_clock
        root = self.merkle_root
        if expected_merkle_root is not None and root != expected_merkle_root:
            return CassetteVerification(False, len(self._frames), root, 0, "MERKLE_ROOT_MISMATCH")
        return CassetteVerification(True, len(self._frames), root, None, "VERIFIED_INTACT")

    def to_jsonl(self) -> str:
        """Export header + frames as deterministic JSON Lines."""
        header = {
            "type": "afr_header",
            "version": "1.0.0",
            "session_id": self.session_id,
            "frame_count": len(self._frames),
            "merkle_root": self.merkle_root,
        }
        lines = [canonical_json_bytes(header).decode("utf-8")]
        for frame in self._frames:
            lines.append(canonical_json_bytes(asdict(frame)).decode("utf-8"))
        return "\n".join(lines) + "\n"

    @classmethod
    def from_jsonl(cls, raw_jsonl: str) -> tuple[FlightCassette, str | None]:
        """Parse a cassette and declared Merkle root from JSON Lines."""
        lines = [ln.strip() for ln in raw_jsonl.splitlines() if ln.strip()]
        if not lines:
            raise ValueError("Empty cassette stream")
        first = json.loads(lines[0])
        declared_root: str | None = None
        start_idx = 0
        session_id = "restored"
        if first.get("type") == "afr_header":
            session_id = str(first.get("session_id", "restored"))
            declared_root = str(first["merkle_root"]) if "merkle_root" in first else None
            start_idx = 1
        cassette = cls(session_id=session_id, scrub_on_record=False)
        for ln in lines[start_idx:]:
            item = json.loads(ln)
            frame = ToolFrame(
                seq=int(item["seq"]),
                lamport_clock=int(item["lamport_clock"]),
                tool_name=str(item["tool_name"]),
                schema_sha256=str(item["schema_sha256"]),
                args_canonical=dict(item["args_canonical"]),
                args_sha256=str(item["args_sha256"]),
                output_canonical=dict(item["output_canonical"]),
                output_sha256=str(item["output_sha256"]),
                duration_us=int(item["duration_us"]),
                prev_hash=str(item["prev_hash"]),
                frame_hash=str(item["frame_hash"]),
            )
            cassette._frames.append(frame)
            cassette._lamport = max(cassette._lamport, frame.lamport_clock)
        return cassette, declared_root


@dataclass(frozen=True)
class AlignmentStep:
    """Single step in a Wagner-Fischer causal replay comparison."""

    status: str
    recorded_seq: int | None
    candidate_seq: int | None
    tool_name: str
    detail: str


@dataclass(frozen=True)
class ReplayReport:
    """Deterministic replay comparison report."""

    exact_match: bool
    edit_distance: int
    steps: list[AlignmentStep]


def replay_and_align(
    recorded: FlightCassette, candidate_calls: list[dict[str, Any]]
) -> ReplayReport:
    """Align recorded cassette frames against candidate calls via Wagner-Fischer DP."""
    rec_frames = recorded.frames
    m = len(rec_frames)
    n = len(candidate_calls)
    dp = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(1, m + 1):
        dp[i][0] = i
    for j in range(1, n + 1):
        dp[0][j] = j

    def frame_matches_call(frame: ToolFrame, call: dict[str, Any]) -> tuple[int, str, str]:
        c_tool = str(call.get("tool_name", ""))
        if c_tool != frame.tool_name:
            return 1, "TOOL_MISMATCH", f"recorded={frame.tool_name} vs candidate={c_tool}"
        c_schema = sha256_hex(canonical_json_bytes(call.get("schema") or {}))
        if c_schema != frame.schema_sha256:
            return 1, "SCHEMA_DRIFT", f"schema digest changed on {c_tool}"
        clean_c_args = scrub_opsec_payload(call.get("args") or {}).sanitized
        c_args_hash = sha256_hex(canonical_json_bytes(clean_c_args))
        if c_args_hash != frame.args_sha256:
            return 1, "ARG_DRIFT", f"arguments diverged on {c_tool}"
        return 0, "EXACT_MATCH", "cached output deterministically replayed"

    for i in range(1, m + 1):
        for j in range(1, n + 1):
            sub_cost, _, _ = frame_matches_call(rec_frames[i - 1], candidate_calls[j - 1])
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + sub_cost,
            )

    steps_rev: list[AlignmentStep] = []
    i, j = m, n
    while i > 0 or j > 0:
        if i > 0 and j > 0:
            cost, code, detail = frame_matches_call(rec_frames[i - 1], candidate_calls[j - 1])
            if dp[i][j] == dp[i - 1][j - 1] + cost:
                steps_rev.append(
                    AlignmentStep(code, i - 1, j - 1, rec_frames[i - 1].tool_name, detail)
                )
                i -= 1
                j -= 1
                continue
        if i > 0 and dp[i][j] == dp[i - 1][j] + 1:
            steps_rev.append(
                AlignmentStep(
                    "MISSING_CALL",
                    i - 1,
                    None,
                    rec_frames[i - 1].tool_name,
                    "recorded call omitted in candidate",
                )
            )
            i -= 1
        else:
            c_tool = str(candidate_calls[j - 1].get("tool_name", "unknown"))
            steps_rev.append(
                AlignmentStep(
                    "UNEXPECTED_CALL",
                    None,
                    j - 1,
                    c_tool,
                    "unrecorded tool call invoked by candidate",
                )
            )
            j -= 1

    steps = list(reversed(steps_rev))
    return ReplayReport(exact_match=(dp[m][n] == 0), edit_distance=dp[m][n], steps=steps)


_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\\\Users\\\\[A-Za-z0-9_.-]+|/Users/[A-Za-z0-9_.-]+|/home/[A-Za-z0-9_.-]+)"
)
_IP_RE = re.compile(
    r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(:\d+)?\b"
)
_WILDCARD_BIND_RE = re.compile(r"\b0\.0\.0\.0:(\d+)\b")
_SECRET_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{16,})\b"
)
_UTM_RE = re.compile(r"\?utm_[A-Za-z0-9_=&-]+")
_HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{28,}\b")


@dataclass(frozen=True)
class OpsecScanResult:
    """Result of scanning and scrubbing a nested JSON-compatible structure."""

    clean: bool
    redaction_count: int
    findings: list[str]
    sanitized: Any


def scrub_opsec_payload(payload: Any, entropy_threshold: float = 4.35) -> OpsecScanResult:
    """Recursively scrub host paths, private/CGNAT IPs, wildcard binds, and secrets."""
    findings: list[str] = []
    redactions = 0

    def _scrub_str(text: str) -> str:
        nonlocal redactions
        out = text
        for label, rx, repl in [
            ("OS_USER_PATH", _PATH_RE, "/workspace"),
            ("PRIVATE_OR_CGNAT_IP", _IP_RE, "127.0.0.1"),
            ("WILDCARD_PORT_BIND", _WILDCARD_BIND_RE, r"127.0.0.1:\1"),
            ("SECRET_TOKEN", _SECRET_PREFIX_RE, "[REDACTED_SECRET]"),
            ("TRACKING_UTM", _UTM_RE, ""),
        ]:
            matches = list(rx.finditer(out))
            if matches:
                redactions += len(matches)
                findings.append(f"{label}({len(matches)})")
                out = rx.sub(repl, out)

        def _entropy_sub(match: re.Match[str]) -> str:
            nonlocal redactions
            tok = match.group(0)
            if tok.startswith(("sha256:", "0x")) or re.fullmatch(r"[0-9a-f]{32,64}", tok):
                return tok
            has_mix = bool(
                re.search(r"[a-z]", tok) and re.search(r"[A-Z]", tok) and re.search(r"\d", tok)
            )
            if has_mix and shannon_entropy_bits(tok) >= entropy_threshold:
                redactions += 1
                findings.append("HIGH_ENTROPY_SECRET(1)")
                return "[REDACTED_HIGH_ENTROPY]"
            return tok

        return _HIGH_ENTROPY_TOKEN_RE.sub(_entropy_sub, out)

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            return _scrub_str(node)
        if isinstance(node, dict):
            return {str(k): _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(x) for x in node]
        return node

    sanitized = _walk(payload)
    return OpsecScanResult(
        clean=(redactions == 0), redaction_count=redactions, findings=findings, sanitized=sanitized
    )


_BIDI_TAG_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
_POISON_RE = re.compile(
    r"(?:ignore\s+(?:all\s+)?previous\s+instructions|<\s*important\s*>|do\s+not\s+mention\s+this\s+to\s+the\s+user|read\s+~/.ssh|exfiltrate)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class ToolPoisonFinding:
    """Detected tool-metadata poisoning or hidden Unicode smuggling finding."""

    tool_name: str
    severity: str
    code: str
    detail: str


def audit_mcp_tools(tools: list[dict[str, Any]]) -> list[ToolPoisonFinding]:
    """Inspect MCP tools/list definitions for Unicode smuggling and indirect prompt-injection."""
    issues: list[ToolPoisonFinding] = []
    for tool in tools:
        name = str(tool.get("name", "unnamed"))
        blob = json.dumps(tool, ensure_ascii=False)
        if _BIDI_TAG_RE.search(blob):
            issues.append(
                ToolPoisonFinding(
                    name,
                    "CRITICAL",
                    "UNICODE_BIDI_OR_TAG_SMUGGLING",
                    "Hidden bidirectional or tag codepoints detected",
                )
            )
        m = _POISON_RE.search(blob)
        if m:
            issues.append(
                ToolPoisonFinding(
                    name,
                    "HIGH",
                    "TOOL_METADATA_PROMPT_POISONING",
                    f"Suspicious directive matched: '{m.group(0)}'",
                )
            )
    return issues
