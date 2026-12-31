"""RFC 6962 SHA-256 Merkle Tree & Offline SVG Attestation Card renderer.

Implements:
- Leaf hashing: SHA256(0x00 || leaf_bytes)
- Internal node hashing: SHA256(0x01 || left || right)
- Empty tree root: SHA256(b"").hexdigest()
- Odd-node carry-up for arbitrary append-only tree sizes
- Inclusion proof generation & constant-time verification
- Offline XML-escaped SVG attestation badges (480x160, zero external assets)
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from .canonical import canonical_json_bytes, canonical_json_str

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
EMPTY_TREE_ROOT = hashlib.sha256(b"").hexdigest()

_VALID_BADGE_STATUSES = {
    "trusted": {
        "label": "TRUSTED",
        "accent": "#10b981",
        "pill_bg": "#064e3b",
        "pill_fg": "#a7f3d0",
    },
    "integrity-only": {
        "label": "INTEGRITY-ONLY",
        "accent": "#38bdf8",
        "pill_bg": "#0c4a6e",
        "pill_fg": "#bae6fd",
    },
    "unverified": {
        "label": "UNVERIFIED",
        "accent": "#f59e0b",
        "pill_bg": "#78350f",
        "pill_fg": "#fde68a",
    },
    "invalid": {
        "label": "INVALID",
        "accent": "#ef4444",
        "pill_bg": "#7f1d1d",
        "pill_fg": "#fecaca",
    },
}


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with millisecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def hash_leaf(leaf_bytes: bytes) -> bytes:
    """RFC 6962 leaf digest: SHA256(0x00 || leaf_bytes)."""
    return hashlib.sha256(LEAF_PREFIX + leaf_bytes).digest()


def hash_children(left: bytes, right: bytes) -> bytes:
    """RFC 6962 interior node digest: SHA256(0x01 || left || right)."""
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


@dataclass(frozen=True)
class ReceiptEntry:
    """Immutable entry stored in the append-only Merkle receipt ledger."""

    receipt_id: str
    leaf_index: int
    leaf_hash: str
    merkle_root: str
    payload: dict[str, Any]
    canonical_json: str
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "leaf_index": self.leaf_index,
            "leaf_hash": self.leaf_hash,
            "merkle_root": self.merkle_root,
            "payload": copy.deepcopy(self.payload),
            "created_at": self.created_at,
        }


class MerkleLog:
    """Append-only RFC 6962 SHA-256 Merkle log with odd-node carry-up."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._leaf_digests: list[bytes] = []
        self._entries: list[ReceiptEntry] = []
        self._by_id: dict[str, ReceiptEntry] = {}

    @property
    def size(self) -> int:
        with self._lock:
            return len(self._entries)

    def entries(self) -> list[ReceiptEntry]:
        with self._lock:
            return list(self._entries)

    def get(self, receipt_id: str) -> ReceiptEntry | None:
        with self._lock:
            return self._by_id.get(receipt_id)

    def get_by_index(self, index: int) -> ReceiptEntry:
        with self._lock:
            if index < 0 or index >= len(self._entries):
                raise IndexError(f"Leaf index {index} out of range (size={len(self._entries)})")
            return self._entries[index]

    def clear(self) -> None:
        with self._lock:
            self._leaf_digests.clear()
            self._entries.clear()
            self._by_id.clear()

    def load_existing(self, entries: list[ReceiptEntry]) -> None:
        """Hydrate log from persisted storage and verify every leaf digest."""
        with self._lock:
            self._leaf_digests.clear()
            self._entries.clear()
            self._by_id.clear()
            for expected_idx, entry in enumerate(entries):
                if entry.leaf_index != expected_idx:
                    raise ValueError(
                        f"Non-contiguous Merkle leaf_index {entry.leaf_index}, expected {expected_idx}"
                    )
                if entry.receipt_id in self._by_id:
                    raise ValueError(f"Duplicate receipt_id '{entry.receipt_id}' in persisted Merkle log")
                computed = hash_leaf(entry.canonical_json.encode("utf-8"))
                if not hmac.compare_digest(computed.hex(), entry.leaf_hash.lower()):
                    raise ValueError(
                        f"Persisted Merkle leaf tampered at index {expected_idx} ({entry.receipt_id})"
                    )
                self._leaf_digests.append(computed)
                self._entries.append(entry)
                self._by_id[entry.receipt_id] = entry

    @staticmethod
    def _compute_root_from_digests(digests: list[bytes]) -> str:
        if not digests:
            return EMPTY_TREE_ROOT
        level = list(digests)
        while len(level) > 1:
            next_level: list[bytes] = []
            for i in range(0, len(level), 2):
                if i + 1 < len(level):
                    next_level.append(hash_children(level[i], level[i + 1]))
                else:
                    # Odd-node carry-up: promote unpaired node directly to next level.
                    next_level.append(level[i])
            level = next_level
        return level[0].hex()

    def root(self) -> str:
        """Return the current hex SHA-256 Merkle root."""
        with self._lock:
            return self._compute_root_from_digests(self._leaf_digests)

    def append(
        self,
        payload: dict[str, Any],
        *,
        receipt_id: str | None = None,
        created_at: str | None = None,
    ) -> ReceiptEntry:
        """Canonicalize *payload*, append as an RFC 6962 leaf, and return the ReceiptEntry."""
        with self._lock:
            frozen_payload = copy.deepcopy(payload)
            rid = receipt_id or str(frozen_payload.get("receipt_id") or f"rcpt_{uuid.uuid4().hex[:12]}")
            if rid in self._by_id:
                raise ValueError(f"Duplicate receipt_id '{rid}' rejected by append-only MerkleLog.")
            ts = created_at or str(frozen_payload.get("timestamp") or utc_now_iso())
            canonical_str = canonical_json_str(frozen_payload)
            leaf_digest = hash_leaf(canonical_str.encode("utf-8"))
            leaf_index = len(self._leaf_digests)
            self._leaf_digests.append(leaf_digest)
            new_root = self._compute_root_from_digests(self._leaf_digests)
            entry = ReceiptEntry(
                receipt_id=rid,
                leaf_index=leaf_index,
                leaf_hash=leaf_digest.hex(),
                merkle_root=new_root,
                payload=frozen_payload,
                canonical_json=canonical_str,
                created_at=ts,
            )
            self._entries.append(entry)
            self._by_id[rid] = entry
            return entry

    def inclusion_proof(self, index: int) -> list[dict[str, str]]:
        """Generate an inclusion proof for leaf at *index* against the current root."""
        with self._lock:
            if index < 0 or index >= len(self._leaf_digests):
                raise IndexError(f"Leaf index {index} out of range (size={len(self._leaf_digests)})")
            proof: list[dict[str, str]] = []
            idx = index
            level = list(self._leaf_digests)
            while len(level) > 1:
                if idx % 2 == 0:
                    if idx + 1 < len(level):
                        proof.append({"position": "right", "hash": level[idx + 1].hex()})
                else:
                    proof.append({"position": "left", "hash": level[idx - 1].hex()})

                next_level: list[bytes] = []
                for i in range(0, len(level), 2):
                    if i + 1 < len(level):
                        next_level.append(hash_children(level[i], level[i + 1]))
                    else:
                        next_level.append(level[i])
                level = next_level
                idx //= 2
            return proof

    @staticmethod
    def verify_inclusion_proof(
        leaf_bytes: bytes | str | dict[str, Any],
        proof: list[dict[str, str]],
        expected_root: str,
    ) -> bool:
        """Verify an inclusion proof against *expected_root* in constant time."""
        if not isinstance(expected_root, str) or len(expected_root) != 64:
            return False
        try:
            bytes.fromhex(expected_root)
        except ValueError:
            return False

        if isinstance(leaf_bytes, dict):
            raw = canonical_json_bytes(leaf_bytes)
        elif isinstance(leaf_bytes, str):
            raw = leaf_bytes.encode("utf-8")
        elif isinstance(leaf_bytes, (bytes, bytearray)):
            raw = bytes(leaf_bytes)
        else:
            return False

        if not isinstance(proof, list):
            return False

        current = hash_leaf(raw)
        for step in proof:
            if not isinstance(step, dict):
                return False
            position = step.get("position")
            sibling_hex = step.get("hash")
            if position not in ("left", "right") or not isinstance(sibling_hex, str):
                return False
            if len(sibling_hex) != 64:
                return False
            try:
                sibling = bytes.fromhex(sibling_hex)
            except ValueError:
                return False
            if position == "left":
                current = hash_children(sibling, current)
            else:
                current = hash_children(current, sibling)

        return hmac.compare_digest(current.hex(), expected_root.lower())


def _strip_xml10_invalid(text: str) -> str:
    """Remove XML 1.0 forbidden C0 control chars, lone surrogates, and non-characters."""
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if code <= 0x08 or code in (0x0B, 0x0C) or (0x0E <= code <= 0x1F):
            continue
        if 0xD800 <= code <= 0xDFFF or code in (0xFFFE, 0xFFFF):
            continue
        out.append(ch)
    return "".join(out)


def _safe_svg_text(value: str, max_len: int) -> str:
    cleaned = " ".join(_strip_xml10_invalid(str(value)).split())
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return xml_escape(cleaned, {'"': "&quot;", "'": "&#39;"})


def render_verification_badge_svg(
    receipt_id: str,
    merkle_root: str,
    status: str,
    summary: str,
) -> str:
    """Render an offline 480x160 XML-escaped SVG attestation card (zero external assets)."""
    normalized_status = status if status in _VALID_BADGE_STATUSES else "unverified"
    theme = _VALID_BADGE_STATUSES[normalized_status]

    safe_receipt = _safe_svg_text(receipt_id, 42)
    safe_root_raw = str(merkle_root or "")
    short_root = (
        f"{safe_root_raw[:16]}...{safe_root_raw[-16:]}"
        if len(safe_root_raw) > 36
        else safe_root_raw
    )
    safe_root = _safe_svg_text(short_root, 44)
    safe_summary = _safe_svg_text(summary, 58)
    safe_label = _safe_svg_text(theme["label"], 24)

    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="480" height="160" '
        'viewBox="0 0 480 160" role="img" '
        f'aria-label="Nymrel AgentRail Attestation {safe_label}">'
        "<defs>"
        '<linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="100%">'
        '<stop offset="0%" stop-color="#0f172a"/>'
        '<stop offset="100%" stop-color="#1e293b"/>'
        "</linearGradient>"
        "</defs>"
        '<rect x="1" y="1" width="478" height="158" rx="12" fill="url(#bg)" '
        f'stroke="{theme["accent"]}" stroke-width="2"/>'
        f'<rect x="16" y="16" width="6" height="128" rx="3" fill="{theme["accent"]}"/>'
        '<text x="34" y="38" fill="#f8fafc" font-size="14" font-weight="700" '
        'font-family="system-ui, -apple-system, Segoe UI, sans-serif">'
        "Nymrel AgentRail · RFC 6962 Attestation</text>"
        f'<rect x="334" y="20" width="130" height="24" rx="12" fill="{theme["pill_bg"]}" '
        f'stroke="{theme["accent"]}" stroke-width="1"/>'
        f'<text x="399" y="36" text-anchor="middle" fill="{theme["pill_fg"]}" '
        'font-size="11" font-weight="700" '
        'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">'
        f"{safe_label}</text>"
        '<text x="34" y="68" fill="#94a3b8" font-size="11" '
        'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">'
        f"RECEIPT  {safe_receipt}</text>"
        '<text x="34" y="92" fill="#94a3b8" font-size="11" '
        'font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace">'
        f"MERKLE   {safe_root}</text>"
        '<line x1="34" y1="108" x2="462" y2="108" stroke="#334155" stroke-width="1"/>'
        '<text x="34" y="132" fill="#e2e8f0" font-size="12" '
        'font-family="system-ui, -apple-system, Segoe UI, sans-serif">'
        f"{safe_summary}</text>"
        "</svg>"
    )
