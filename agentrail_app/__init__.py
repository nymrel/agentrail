"""Nymrel AgentRail — 7-in-1 Transactional Runtime for AI Agent Actions.

Zero-dependency Python 3.11+ package uniting PermitMesh, Sandstorm CoW,
ShadowBranch, HumanGate, UndoRail, TraceForge, and ProofChain over SQLite WAL
and an append-only RFC 6962 SHA-256 Merkle log.
"""

from __future__ import annotations

from .core.service import (
    AGENTRAIL_VERSION,
    BUNDLE_SCHEMA,
    RECEIPT_SCHEMA,
    AgentRailService,
    ServiceError,
)

__version__ = "1.0.0"

__all__ = [
    "AGENTRAIL_VERSION",
    "AgentRailService",
    "BUNDLE_SCHEMA",
    "RECEIPT_SCHEMA",
    "ServiceError",
    "__version__",
]
