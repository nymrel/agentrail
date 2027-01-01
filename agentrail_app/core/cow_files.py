"""Sandstorm Local Workspace Copy-on-Write (CoW) Engine.

Pure Python 3.11+ stdlib implementation featuring:
- Content-addressed ObjectStore (objects/<sha[:2]>/<sha>) with SHA-256 verification
- Deterministic sorted `rel_path:sha256:size` workspace tree hashing
- Symlink / NTFS junction / reparse point rejection (_is_path_redirect)
- Zero live disk writes during staging (stage_file_write / stage_file_delete)
- Pre-staging SecretExfiltrationGuard scan (zero raw secret echo)
- Transactional workspace checkpoints with dry-run unified diff preview & atomic rollback
- Durable Write-Ahead Crash-Recovery Journal (SQLite WAL + atomic file fallback)
  with deterministic startup replay to SHA-256 verified tree hash
- Verified 3-phase rollback:
  Phase 1: delete newly created files
  Phase 2: SHA-verify and restore modified/deleted files from ObjectStore
  Phase 3: prune empty directories and verify restored tree hash == pre-commit tree hash
"""

from __future__ import annotations

import difflib
import json
import os
import sqlite3
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any

from .canonical import sha256_hex
from .merkle import utc_now_iso
from .policy import PathSandbox, SecretExfiltrationGuard, is_path_redirect

_is_path_redirect = is_path_redirect


class CoWFileError(Exception):
    """Structured error raised by the Sandstorm CoW file engine."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status
        self.details = details or {}


class ObjectStore:
    """Content-addressed immutable blob store under objects/<sha[:2]>/<sha>."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = Path(base_dir)
        self.objects_dir = self.base_dir / "objects"
        self.objects_dir.mkdir(parents=True, exist_ok=True)

    def _blob_path(self, sha: str) -> Path:
        if len(sha) != 64:
            raise ValueError(f"Invalid SHA-256 digest: {sha!r}")
        bytes.fromhex(sha)
        return self.objects_dir / sha[:2] / sha

    def put(self, data: bytes) -> str:
        """Store *data* atomically and return its lowercase hex SHA-256."""
        digest = sha256_hex(data)
        target = self._blob_path(digest)
        if target.exists():
            return digest
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".obj_", dir=str(target.parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
        return digest

    def exists(self, sha: str) -> bool:
        try:
            return self._blob_path(sha).is_file()
        except ValueError:
            return False

    def get(self, sha: str) -> bytes:
        """Load blob *sha* and verify its cryptographic SHA-256 integrity."""
        target = self._blob_path(sha)
        if not target.is_file():
            raise CoWFileError(
                "ERR_OBJECT_MISSING",
                f"Content-addressed object '{sha}' not found.",
                status=500,
            )
        data = target.read_bytes()
        actual = sha256_hex(data)
        if actual != sha.lower():
            raise CoWFileError(
                "ERR_OBJECT_CORRUPT",
                f"Object integrity mismatch: expected {sha}, got {actual}.",
                status=500,
            )
        return data


def _atomic_write_file(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".cow_", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def compute_workspace_tree_hash(workspace_dir: Path) -> tuple[str, dict[str, dict[str, Any]]]:
    """Compute sorted `rel_path:sha256:size` hash over *workspace_dir*, rejecting redirects."""
    root = Path(workspace_dir)
    root.mkdir(parents=True, exist_ok=True)
    if _is_path_redirect(root):
        raise CoWFileError(
            "ERR_SYMLINK_ESCAPE",
            "Workspace root itself cannot be a symlink or junction.",
            status=403,
        )

    manifest: dict[str, dict[str, Any]] = {}
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_dir = Path(dirpath)
        # Reject any symlinked/junctioned subdirectory immediately
        for dname in sorted(dirnames):
            sub = current_dir / dname
            if _is_path_redirect(sub):
                raise CoWFileError(
                    "ERR_SYMLINK_ESCAPE",
                    f"Symlink or junction directory rejected during tree scan: '{dname}'.",
                    status=403,
                )
        for fname in sorted(filenames):
            fpath = current_dir / fname
            if _is_path_redirect(fpath):
                raise CoWFileError(
                    "ERR_SYMLINK_ESCAPE",
                    f"Symlink or junction file rejected during tree scan: '{fname}'.",
                    status=403,
                )
            rel_posix = fpath.relative_to(root).as_posix()
            raw = fpath.read_bytes()
            manifest[rel_posix] = {
                "sha256": sha256_hex(raw),
                "size": len(raw),
            }

    lines = [
        f"{rel}:{meta['sha256']}:{meta['size']}"
        for rel, meta in sorted(manifest.items(), key=lambda kv: kv[0])
    ]
    tree_hash = sha256_hex("\n".join(lines).encode("utf-8"))
    return tree_hash, manifest


def _tree_hash_from_manifest(manifest: dict[str, dict[str, Any]]) -> str:
    lines = [
        f"{rel}:{meta['sha256']}:{meta['size']}"
        for rel, meta in sorted(manifest.items(), key=lambda kv: kv[0])
    ]
    return sha256_hex("\n".join(lines).encode("utf-8"))


_SAMPLE_WORKSPACE_FILES: dict[str, str] = {
    "runbooks/sla_credit_policy.md": (
        "# Acme Synthetic Corp — SLA Credit Runbook\n\n"
        "- Enterprise tier outage > 60 minutes qualifies for up to $500.00 auto-credit.\n"
        "- Any external customer notification requires explicit human approval.\n"
    ),
    "config/billing_thresholds.json": (
        '{\n'
        '  "company": "Acme Synthetic Corp",\n'
        '  "auto_credit_cap_usd": "500.00",\n'
        '  "chargeback_hold_threshold_usd": "1000.00",\n'
        '  "synthetic_mock_only": true\n'
        '}\n'
    ),
    "incidents/tkt_4012_notes.md": (
        "# Incident tkt_4012\n\n"
        "- Account: acct_acme_001 (Acme Synthetic Corp)\n"
        "- Status: escalated\n"
        "- SLA Breach Minutes: 94\n"
    ),
}


class CoWFileEngine:
    """Sandstorm Copy-on-Write local workspace staging, diff, commit, and 3-phase rollback."""

    def __init__(
        self,
        workspace_dir: Path,
        store_dir: Path,
        *,
        conn: sqlite3.Connection | None = None,
        secret_guard: SecretExfiltrationGuard | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.workspace_dir = Path(workspace_dir)
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        self.store_dir = Path(store_dir)
        self.store_dir.mkdir(parents=True, exist_ok=True)
        self.object_store = ObjectStore(self.store_dir)
        self.secret_guard = secret_guard or SecretExfiltrationGuard()
        self.sandbox = PathSandbox([self.workspace_dir])
        self._conn = conn
        self._journal_file = self.store_dir / "cow-wal-journal.json"
        self._staged: dict[str, dict[str, dict[str, Any]]] = {}
        self._commits: dict[str, dict[str, Any]] = {}
        self._checkpoints: dict[str, dict[str, Any]] = {}
        self._journals: dict[str, dict[str, Any]] = {}
        if self._conn is not None:
            self._init_schema()
            self._load_persisted()
        else:
            self._load_file_journals()

    def _init_schema(self) -> None:
        assert self._conn is not None
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS file_staged_ops (
                branch_id TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                op_json TEXT NOT NULL,
                PRIMARY KEY (branch_id, rel_path)
            );
            CREATE TABLE IF NOT EXISTS file_commit_manifests (
                branch_id TEXT PRIMARY KEY,
                manifest_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cow_checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                tree_hash TEXT NOT NULL,
                file_count INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                manifest_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cow_wal_journal (
                journal_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                ref_id TEXT NOT NULL,
                state TEXT NOT NULL,
                pre_tree_hash TEXT NOT NULL,
                target_tree_hash TEXT,
                plan_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def _load_persisted(self) -> None:
        assert self._conn is not None
        self._staged.clear()
        self._commits.clear()
        self._checkpoints.clear()
        self._journals.clear()
        for row in self._conn.execute("SELECT branch_id, rel_path, op_json FROM file_staged_ops"):
            self._staged.setdefault(row[0], {})[row[1]] = json.loads(row[2])
        for row in self._conn.execute("SELECT branch_id, manifest_json FROM file_commit_manifests"):
            self._commits[row[0]] = json.loads(row[1])
        for row in self._conn.execute(
            "SELECT checkpoint_id, label, tree_hash, file_count, total_bytes, manifest_json, created_at "
            "FROM cow_checkpoints ORDER BY created_at ASC"
        ):
            self._checkpoints[row[0]] = {
                "checkpoint_id": row[0],
                "label": row[1],
                "tree_hash": row[2],
                "file_count": int(row[3]),
                "total_bytes": int(row[4]),
                "manifest": json.loads(row[5]),
                "created_at": row[6],
            }
        for row in self._conn.execute(
            "SELECT journal_id, kind, ref_id, state, pre_tree_hash, target_tree_hash, plan_json, created_at, updated_at "
            "FROM cow_wal_journal ORDER BY created_at ASC"
        ):
            self._journals[row[0]] = {
                "journal_id": row[0],
                "kind": row[1],
                "ref_id": row[2],
                "state": row[3],
                "pre_tree_hash": row[4],
                "target_tree_hash": row[5],
                "plan": json.loads(row[6]),
                "created_at": row[7],
                "updated_at": row[8],
            }

    def _load_file_journals(self) -> None:
        self._journals.clear()
        if not self._journal_file.is_file():
            return
        try:
            loaded = json.loads(self._journal_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if isinstance(loaded, dict):
            for jid, rec in loaded.items():
                if isinstance(rec, dict):
                    self._journals[str(jid)] = rec

    def _persist_journal(self, entry: dict[str, Any]) -> None:
        self._journals[entry["journal_id"]] = entry
        if self._conn is not None:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO cow_wal_journal (
                    journal_id, kind, ref_id, state, pre_tree_hash,
                    target_tree_hash, plan_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["journal_id"],
                    entry["kind"],
                    entry["ref_id"],
                    entry["state"],
                    entry["pre_tree_hash"],
                    entry.get("target_tree_hash"),
                    json.dumps(entry["plan"], sort_keys=True),
                    entry["created_at"],
                    entry["updated_at"],
                ),
            )
            self._conn.commit()
        else:
            _atomic_write_file(
                self._journal_file,
                json.dumps(self._journals, sort_keys=True).encode("utf-8"),
            )

    def _open_journal(
        self,
        *,
        kind: str,
        ref_id: str,
        state: str,
        pre_tree_hash: str,
        target_tree_hash: str | None,
        plan: dict[str, Any],
    ) -> dict[str, Any]:
        now = utc_now_iso()
        entry = {
            "journal_id": f"wal_{uuid.uuid4().hex[:12]}",
            "kind": kind,
            "ref_id": ref_id,
            "state": state,
            "pre_tree_hash": pre_tree_hash,
            "target_tree_hash": target_tree_hash,
            "plan": plan,
            "created_at": now,
            "updated_at": now,
        }
        self._persist_journal(entry)
        return entry

    def _finish_journal(self, entry: dict[str, Any], new_state: str) -> None:
        entry["state"] = new_state
        entry["updated_at"] = utc_now_iso()
        self._persist_journal(entry)

    def list_journals(self, *, active_only: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            active_states = {"COMMITTING", "ROLLING_BACK", "RESTORING"}
            items = list(self._journals.values())
            if active_only:
                items = [j for j in items if j["state"] in active_states]
            return [dict(j) for j in items]

    def _is_strictly_inside_workspace(self, path: Path) -> bool:
        """Return True iff *path* is not a redirect and its realpath lies strictly inside workspace_dir."""
        if _is_path_redirect(path):
            return False
        root_real = os.path.normcase(os.path.realpath(str(self.workspace_dir)))
        target_real = os.path.normcase(os.path.realpath(str(path)))
        if target_real == root_real:
            return False
        try:
            return os.path.commonpath([root_real, target_real]) == root_real
        except ValueError:
            return False

    def _assert_safe_workspace_mutation_target(self, path: Path) -> None:
        """Assert *path* is neither a redirect nor outside workspace_dir before unlink/rmdir."""
        if _is_path_redirect(path) or not self._is_strictly_inside_workspace(path):
            raise CoWFileError(
                "ERR_SYMLINK_ESCAPE",
                "Refused filesystem mutation on redirect or out-of-workspace path.",
                status=403,
            )

    def reset_workspace(self, *, seed_samples: bool = True) -> dict[str, Any]:
        """Reset staged/committed state and restore a clean synthetic workspace safely top-down."""
        with self._lock:
            self._staged.clear()
            self._commits.clear()
            self._checkpoints.clear()
            self._journals.clear()
            if self._conn is not None:
                self._conn.execute("DELETE FROM file_staged_ops")
                self._conn.execute("DELETE FROM file_commit_manifests")
                self._conn.execute("DELETE FROM cow_checkpoints")
                self._conn.execute("DELETE FROM cow_wal_journal")
                self._conn.commit()
            elif self._journal_file.exists():
                self._journal_file.unlink(missing_ok=True)

            if self.workspace_dir.exists():
                if _is_path_redirect(self.workspace_dir):
                    raise CoWFileError(
                        "ERR_SYMLINK_ESCAPE",
                        "Workspace root cannot be a symlink or junction.",
                        status=403,
                    )

                dirs_to_remove: list[Path] = []
                for dirpath, dirnames, filenames in os.walk(
                    self.workspace_dir, topdown=True, followlinks=False
                ):
                    cur = Path(dirpath)
                    if cur != self.workspace_dir:
                        self._assert_safe_workspace_mutation_target(cur)

                    # Prune redirect directories BEFORE descending into them
                    safe_dirnames: list[str] = []
                    for dname in list(dirnames):
                        sub = cur / dname
                        if _is_path_redirect(sub):
                            raise CoWFileError(
                                "ERR_SYMLINK_ESCAPE",
                                "Refused to descend into or mutate symlink/junction directory during reset.",
                                status=403,
                            )
                        self._assert_safe_workspace_mutation_target(sub)
                        safe_dirnames.append(dname)
                        dirs_to_remove.append(sub)
                    dirnames[:] = safe_dirnames

                    for fname in filenames:
                        fpath = cur / fname
                        self._assert_safe_workspace_mutation_target(fpath)
                        fpath.unlink(missing_ok=True)

                # Remove collected directories in strict reverse depth order
                dirs_to_remove.sort(key=lambda p: len(p.parts), reverse=True)
                for sub_dir in dirs_to_remove:
                    self._assert_safe_workspace_mutation_target(sub_dir)
                    try:
                        sub_dir.rmdir()
                    except OSError:
                        pass

            if seed_samples:
                self.ensure_sample_workspace(force=True)
            tree_hash, manifest = compute_workspace_tree_hash(self.workspace_dir)
            return {"tree_hash": tree_hash, "file_count": len(manifest)}

    def ensure_sample_workspace(self, *, force: bool = False) -> None:
        """Seed sterile synthetic sample files into workspace if empty (or *force*)."""
        with self._lock:
            self.workspace_dir.mkdir(parents=True, exist_ok=True)
            existing = list(self.workspace_dir.rglob("*"))
            if existing and not force:
                return
            for rel_path, content in _SAMPLE_WORKSPACE_FILES.items():
                target = self.workspace_dir / rel_path
                _atomic_write_file(target, content.encode("utf-8"))

    def _validate_rel_path(self, rel_path: str) -> tuple[str, Path]:
        if Path(rel_path).is_absolute():
            raise CoWFileError(
                "ERR_ABSOLUTE_PATH_FORBIDDEN",
                "CoW workspace operations require workspace-relative paths.",
                status=400,
            )
        res = self.sandbox.check_path(rel_path, write=True)
        if not res.allowed or res.resolved_path is None:
            raise CoWFileError(res.code, res.reason, status=403)

        resolved = Path(res.resolved_path)
        root_real = Path(os.path.realpath(str(self.workspace_dir)))
        try:
            rel_posix = resolved.relative_to(root_real).as_posix()
        except ValueError as exc:
            raise CoWFileError(
                "ERR_SANDBOX_ESCAPE",
                "Resolved path escapes workspace root.",
                status=403,
            ) from exc

        if not rel_posix or rel_posix == ".":
            raise CoWFileError(
                "ERR_INVALID_PATH",
                "Target path cannot be the workspace root directory itself.",
                status=400,
            )

        # Explicitly walk every path component to block symlinks/junctions (zero raw path echo)
        walk = self.workspace_dir
        for part in Path(rel_posix).parts:
            walk = walk / part
            if _is_path_redirect(walk):
                raise CoWFileError(
                    "ERR_SYMLINK_ESCAPE",
                    "Symlink or junction redirect rejected inside workspace path.",
                    status=403,
                )

        return rel_posix, self.workspace_dir / rel_posix

    def _persist_staged_op(self, branch_id: str, rel_path: str, op: dict[str, Any]) -> None:
        if self._conn is not None:
            self._conn.execute(
                "INSERT OR REPLACE INTO file_staged_ops (branch_id, rel_path, op_json) VALUES (?, ?, ?)",
                (branch_id, rel_path, json.dumps(op, sort_keys=True)),
            )
            self._conn.commit()

    def _clear_staged_branch(self, branch_id: str) -> None:
        self._staged.pop(branch_id, None)
        if self._conn is not None:
            self._conn.execute("DELETE FROM file_staged_ops WHERE branch_id = ?", (branch_id,))
            self._conn.commit()

    def stage_file_write(
        self,
        branch_id: str,
        rel_path: str,
        content: str | bytes,
        *,
        op_type: str | None = None,
    ) -> dict[str, Any]:
        """Stage a create/update in the CoW overlay with ZERO live disk writes."""
        with self._lock:
            rel_posix, target = self._validate_rel_path(rel_path)

            raw_bytes = content.encode("utf-8") if isinstance(content, str) else bytes(content)

            # Secret scan BEFORE staging or persisting blobs (UTF-8 replace, UTF-16LE/BE, URL/base64)
            scan = self.secret_guard.scan({"path": rel_posix, "content": raw_bytes})
            if scan.blocked:
                raise CoWFileError(
                    "ERR_SECRET_EXFILTRATION_BLOCKED",
                    "File write blocked: detected credential material (redacted).",
                    status=403,
                    details={"findings": scan.findings},
                )

            live_exists = target.is_file()
            base_sha: str | None = None
            base_size = 0
            if live_exists:
                if _is_path_redirect(target):
                    raise CoWFileError(
                        "ERR_SYMLINK_ESCAPE",
                        f"Symlink target rejected at '{rel_posix}'.",
                        status=403,
                    )
                base_bytes = target.read_bytes()
                base_sha = self.object_store.put(base_bytes)
                base_size = len(base_bytes)

            effective_op = op_type or ("update" if live_exists else "create")
            if effective_op not in ("create", "update"):
                raise CoWFileError(
                    "ERR_INVALID_FILE_OP",
                    f"Unsupported write operation '{effective_op}'.",
                    status=400,
                )

            new_sha = self.object_store.put(raw_bytes)
            op = {
                "op": effective_op,
                "rel_path": rel_posix,
                "base_sha": base_sha,
                "base_size": base_size,
                "new_sha": new_sha,
                "new_size": len(raw_bytes),
            }
            self._staged.setdefault(branch_id, {})[rel_posix] = op
            self._persist_staged_op(branch_id, rel_posix, op)
            return dict(op)

    def stage_file_delete(self, branch_id: str, rel_path: str) -> dict[str, Any]:
        """Stage a file deletion in the CoW overlay with ZERO live disk writes."""
        with self._lock:
            rel_posix, target = self._validate_rel_path(rel_path)
            live_exists = target.is_file()
            prior_staged = self._staged.get(branch_id, {}).get(rel_posix)

            if not live_exists and prior_staged is None:
                raise CoWFileError(
                    "ERR_FILE_NOT_FOUND",
                    f"Cannot stage delete for non-existent file '{rel_posix}'.",
                    status=404,
                )

            base_sha: str | None = None
            base_size = 0
            if live_exists:
                if _is_path_redirect(target):
                    raise CoWFileError(
                        "ERR_SYMLINK_ESCAPE",
                        f"Symlink target rejected at '{rel_posix}'.",
                        status=403,
                    )
                base_bytes = target.read_bytes()
                base_sha = self.object_store.put(base_bytes)
                base_size = len(base_bytes)

            op = {
                "op": "delete",
                "rel_path": rel_posix,
                "base_sha": base_sha,
                "base_size": base_size,
                "new_sha": None,
                "new_size": 0,
            }
            self._staged.setdefault(branch_id, {})[rel_posix] = op
            self._persist_staged_op(branch_id, rel_posix, op)
            return dict(op)

    def staged_ops(self, branch_id: str) -> list[dict[str, Any]]:
        with self._lock:
            ops = self._staged.get(branch_id, {})
            return [dict(ops[k]) for k in sorted(ops.keys())]

    def has_commit(self, branch_id: str) -> bool:
        with self._lock:
            return branch_id in self._commits

    def preview_diff(self, branch_id: str) -> dict[str, Any]:
        """Generate semantic unified diffs and projected tree hash for *branch_id*."""
        with self._lock:
            base_tree_hash, live_manifest = compute_workspace_tree_hash(self.workspace_dir)
            projected = dict(live_manifest)
            staged = self._staged.get(branch_id, {})

            diffs: list[dict[str, Any]] = []
            added_lines = 0
            removed_lines = 0
            counts = {"create": 0, "update": 0, "delete": 0}
            drifted_paths: list[str] = []

            for rel_posix in sorted(staged.keys()):
                op = staged[rel_posix]
                op_kind = op["op"]
                counts[op_kind] = counts.get(op_kind, 0) + 1

                live_entry = live_manifest.get(rel_posix)
                live_sha = live_entry["sha256"] if live_entry else None
                if live_sha != op["base_sha"]:
                    drifted_paths.append(rel_posix)

                old_text = ""
                if op["base_sha"]:
                    old_text = self.object_store.get(op["base_sha"]).decode("utf-8", errors="replace")
                new_text = ""
                if op["new_sha"]:
                    new_text = self.object_store.get(op["new_sha"]).decode("utf-8", errors="replace")

                diff_lines = list(
                    difflib.unified_diff(
                        old_text.splitlines(keepends=True),
                        new_text.splitlines(keepends=True),
                        fromfile=f"a/{rel_posix}",
                        tofile=f"b/{rel_posix}",
                    )
                )
                for line in diff_lines:
                    if line.startswith("+") and not line.startswith("+++"):
                        added_lines += 1
                    elif line.startswith("-") and not line.startswith("---"):
                        removed_lines += 1

                if op_kind == "delete":
                    projected.pop(rel_posix, None)
                else:
                    projected[rel_posix] = {
                        "sha256": op["new_sha"],
                        "size": op["new_size"],
                    }

                diffs.append(
                    {
                        "op": op_kind,
                        "rel_path": rel_posix,
                        "base_sha": op["base_sha"],
                        "new_sha": op["new_sha"],
                        "unified_diff": "".join(diff_lines),
                    }
                )

            post_tree_hash = _tree_hash_from_manifest(projected)
            return {
                "branch_id": branch_id,
                "staged_count": len(staged),
                "files_created": counts["create"],
                "files_updated": counts["update"],
                "files_deleted": counts["delete"],
                "added_lines": added_lines,
                "removed_lines": removed_lines,
                "base_tree_hash": base_tree_hash,
                "projected_tree_hash": post_tree_hash,
                "drifted_paths": drifted_paths,
                "diffs": diffs,
            }

    def commit(self, branch_id: str) -> dict[str, Any]:
        """Atomically apply staged CoW file ops to the live workspace and save rollback manifest."""
        with self._lock:
            staged = self._staged.get(branch_id, {})
            pre_tree_hash, _ = compute_workspace_tree_hash(self.workspace_dir)
            if not staged:
                return {
                    "branch_id": branch_id,
                    "committed": True,
                    "files_changed": 0,
                    "pre_tree_hash": pre_tree_hash,
                    "post_tree_hash": pre_tree_hash,
                }

            # Re-validate every path AND verify live file SHA matches staged base_sha (TOCTOU + drift guard)
            validated: list[tuple[str, Path, dict[str, Any]]] = []
            for rel_posix in sorted(staged.keys()):
                norm_rel, target = self._validate_rel_path(rel_posix)
                op = staged[rel_posix]
                if op["new_sha"] is not None:
                    # Verify object store blob integrity before applying anything
                    self.object_store.get(op["new_sha"])
                if op["base_sha"] is not None:
                    self.object_store.get(op["base_sha"])

                if target.exists():
                    self._assert_safe_workspace_mutation_target(target)
                live_sha = sha256_hex(target.read_bytes()) if target.is_file() else None
                if live_sha != op["base_sha"]:
                    raise CoWFileError(
                        "ERR_DRIFT",
                        "Live workspace file drifted since staging; restage required before commit.",
                        status=409,
                        details={
                            "rel_path": norm_rel,
                            "expected_base_sha": op["base_sha"],
                            "actual_live_sha": live_sha,
                        },
                    )
                validated.append((norm_rel, target, op))

            # Pre-capture rollback plan and write durable WAL journal BEFORE touching disk!
            planned_created: list[str] = []
            planned_updated: list[dict[str, str]] = []
            planned_deleted: list[dict[str, str]] = []
            for rel_posix, target, op in validated:
                live_exists = target.is_file()
                if op["op"] == "delete":
                    if live_exists:
                        actual_base = self.object_store.put(target.read_bytes())
                        planned_deleted.append({"rel_path": rel_posix, "base_sha": actual_base})
                elif live_exists:
                    actual_base = self.object_store.put(target.read_bytes())
                    planned_updated.append(
                        {"rel_path": rel_posix, "base_sha": actual_base, "new_sha": op["new_sha"]}
                    )
                else:
                    planned_created.append(rel_posix)

            journal = self._open_journal(
                kind="branch_commit",
                ref_id=branch_id,
                state="COMMITTING",
                pre_tree_hash=pre_tree_hash,
                target_tree_hash=None,
                plan={
                    "branch_id": branch_id,
                    "pre_tree_hash": pre_tree_hash,
                    "created_paths": planned_created,
                    "updated_items": planned_updated,
                    "deleted_items": planned_deleted,
                },
            )

            created_paths: list[str] = []
            updated_items: list[dict[str, str]] = []
            deleted_items: list[dict[str, str]] = []

            try:
                for rel_posix, target, op in validated:
                    live_exists = target.is_file()
                    if op["op"] == "delete":
                        if live_exists:
                            self._assert_safe_workspace_mutation_target(target)
                            actual_base = self.object_store.put(target.read_bytes())
                            target.unlink()
                            deleted_items.append({"rel_path": rel_posix, "base_sha": actual_base})
                    else:
                        new_bytes = self.object_store.get(op["new_sha"])
                        if live_exists:
                            self._assert_safe_workspace_mutation_target(target)
                            actual_base = self.object_store.put(target.read_bytes())
                            _atomic_write_file(target, new_bytes)
                            updated_items.append(
                                {
                                    "rel_path": rel_posix,
                                    "base_sha": actual_base,
                                    "new_sha": op["new_sha"],
                                }
                            )
                        else:
                            _atomic_write_file(target, new_bytes)
                            created_paths.append(rel_posix)

                # Prune empty directories left behind by deletions
                self._prune_empty_dirs()
            except Exception:
                # Emergency rollback of partial file writes before propagating
                partial_manifest = {
                    "branch_id": branch_id,
                    "pre_tree_hash": pre_tree_hash,
                    "created_paths": created_paths,
                    "updated_items": updated_items,
                    "deleted_items": deleted_items,
                }
                self._execute_3phase_rollback(partial_manifest)
                self._finish_journal(journal, "ROLLED_BACK")
                raise

            post_tree_hash, _ = compute_workspace_tree_hash(self.workspace_dir)
            manifest = {
                "branch_id": branch_id,
                "pre_tree_hash": pre_tree_hash,
                "post_tree_hash": post_tree_hash,
                "created_paths": created_paths,
                "updated_items": updated_items,
                "deleted_items": deleted_items,
                "rolled_back": False,
                "journal_id": journal["journal_id"],
            }
            self._commits[branch_id] = manifest
            if self._conn is not None:
                self._conn.execute(
                    "INSERT OR REPLACE INTO file_commit_manifests (branch_id, manifest_json) VALUES (?, ?)",
                    (branch_id, json.dumps(manifest, sort_keys=True)),
                )
                self._conn.commit()
            self._finish_journal(journal, "COMMITTED")
            self._clear_staged_branch(branch_id)
            return {
                "branch_id": branch_id,
                "committed": True,
                "files_changed": len(created_paths) + len(updated_items) + len(deleted_items),
                "created_paths": created_paths,
                "updated_paths": [x["rel_path"] for x in updated_items],
                "deleted_paths": [x["rel_path"] for x in deleted_items],
                "pre_tree_hash": pre_tree_hash,
                "post_tree_hash": post_tree_hash,
                "journal_id": journal["journal_id"],
            }

    def _prune_empty_dirs(self) -> list[str]:
        """Top-down redirect-pruning empty directory cleanup in strict reverse depth order."""
        if not self.workspace_dir.exists() or _is_path_redirect(self.workspace_dir):
            return []

        candidate_dirs: list[Path] = []
        for dirpath, dirnames, _filenames in os.walk(
            self.workspace_dir, topdown=True, followlinks=False
        ):
            cur = Path(dirpath)
            if cur != self.workspace_dir and not self._is_strictly_inside_workspace(cur):
                dirnames[:] = []
                continue
            safe_dirnames: list[str] = []
            for dname in list(dirnames):
                sub = cur / dname
                # Prune symlink/junction directories BEFORE descending
                if _is_path_redirect(sub) or not self._is_strictly_inside_workspace(sub):
                    continue
                safe_dirnames.append(dname)
                candidate_dirs.append(sub)
            dirnames[:] = safe_dirnames

        candidate_dirs.sort(key=lambda p: len(p.parts), reverse=True)
        pruned: list[str] = []
        for cur in candidate_dirs:
            if not cur.exists():
                continue
            self._assert_safe_workspace_mutation_target(cur)
            try:
                if not any(cur.iterdir()):
                    cur.rmdir()
                    pruned.append(cur.relative_to(self.workspace_dir).as_posix())
            except OSError:
                pass
        return sorted(pruned)

    def _execute_3phase_rollback(self, manifest: dict[str, Any]) -> dict[str, Any]:
        # Phase 1: delete newly created files
        phase1_deleted: list[str] = []
        for rel_posix in manifest.get("created_paths", []):
            _, target = self._validate_rel_path(rel_posix)
            if target.exists():
                self._assert_safe_workspace_mutation_target(target)
                target.unlink()
                phase1_deleted.append(rel_posix)

        # Phase 2: SHA-verify & restore modified/deleted files from ObjectStore
        phase2_restored: list[dict[str, str]] = []
        for item in list(manifest.get("updated_items", [])) + list(manifest.get("deleted_items", [])):
            rel_posix = item["rel_path"]
            base_sha = item["base_sha"]
            _, target = self._validate_rel_path(rel_posix)
            restored_bytes = self.object_store.get(base_sha)  # SHA-verified on load
            _atomic_write_file(target, restored_bytes)
            disk_sha = sha256_hex(target.read_bytes())
            if disk_sha != base_sha:
                raise CoWFileError(
                    "ERR_ROLLBACK_SHA_MISMATCH",
                    f"Post-restore SHA mismatch for '{rel_posix}': expected {base_sha}, got {disk_sha}.",
                    status=500,
                )
            phase2_restored.append({"rel_path": rel_posix, "verified_sha": disk_sha})

        # Phase 3: prune empty directories
        phase3_pruned_dirs = self._prune_empty_dirs()

        restored_tree_hash, _ = compute_workspace_tree_hash(self.workspace_dir)
        pre_tree_hash = manifest["pre_tree_hash"]
        return {
            "phase1_deleted": phase1_deleted,
            "phase2_restored": phase2_restored,
            "phase3_pruned_dirs": phase3_pruned_dirs,
            "pre_tree_hash": pre_tree_hash,
            "restored_tree_hash": restored_tree_hash,
            "tree_hash_verified": restored_tree_hash == pre_tree_hash,
        }

    def rollback(self, branch_id: str) -> dict[str, Any]:
        """Run verified 3-phase rollback for a previously committed file branch."""
        with self._lock:
            manifest = self._commits.get(branch_id)
            if manifest is None:
                return {
                    "branch_id": branch_id,
                    "rolled_back": False,
                    "reason": "no_committed_file_changes",
                }
            if manifest.get("rolled_back"):
                raise CoWFileError(
                    "ERR_ALREADY_ROLLED_BACK",
                    f"File changes for branch '{branch_id}' were already rolled back.",
                    status=409,
                )

            journal = self._open_journal(
                kind="branch_rollback",
                ref_id=branch_id,
                state="ROLLING_BACK",
                pre_tree_hash=manifest.get("post_tree_hash", ""),
                target_tree_hash=manifest["pre_tree_hash"],
                plan=manifest,
            )
            result = self._execute_3phase_rollback(manifest)
            manifest["rolled_back"] = True
            if self._conn is not None:
                self._conn.execute(
                    "INSERT OR REPLACE INTO file_commit_manifests (branch_id, manifest_json) VALUES (?, ?)",
                    (branch_id, json.dumps(manifest, sort_keys=True)),
                )
                self._conn.commit()
            self._finish_journal(journal, "ROLLED_BACK")
            return {
                "branch_id": branch_id,
                "rolled_back": True,
                "journal_id": journal["journal_id"],
                **result,
            }

    # ------------------------------------------------------------------
    # Transactional Workspace Checkpoints & Crash-Recovery Journal Replay
    # ------------------------------------------------------------------

    _CHECKPOINT_IGNORED_DIRS: frozenset[str] = frozenset(
        {".git", ".agentrail", ".agentrail-data", "node_modules", "__pycache__", ".venv"}
    )

    def _scan_checkpoint_workspace(self) -> tuple[str, dict[str, dict[str, Any]], list[str]]:
        """Scan workspace for checkpoints, rejecting redirects and skipping VCS/sensitive files."""
        root = self.workspace_dir
        root.mkdir(parents=True, exist_ok=True)
        if _is_path_redirect(root):
            raise CoWFileError(
                "ERR_SYMLINK_ESCAPE",
                "Workspace root itself cannot be a symlink or junction.",
                status=403,
            )

        manifest: dict[str, dict[str, Any]] = {}
        skipped_sensitive: list[str] = []
        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            current_dir = Path(dirpath)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                sub = current_dir / dname
                if _is_path_redirect(sub):
                    raise CoWFileError(
                        "ERR_SYMLINK_ESCAPE",
                        f"Symlink or junction directory rejected during checkpoint scan: '{dname}'.",
                        status=403,
                    )
                if dname in self._CHECKPOINT_IGNORED_DIRS:
                    continue
                kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                fpath = current_dir / fname
                if _is_path_redirect(fpath):
                    raise CoWFileError(
                        "ERR_SYMLINK_ESCAPE",
                        f"Symlink or junction file rejected during checkpoint scan: '{fname}'.",
                        status=403,
                    )
                rel_posix = fpath.relative_to(root).as_posix()
                path_res = self.sandbox.check_path(rel_posix, write=True)
                if not path_res.allowed:
                    if path_res.code == "ERR_SENSITIVE_PATH":
                        skipped_sensitive.append(rel_posix)
                        continue
                    raise CoWFileError(path_res.code, path_res.reason, status=403)
                raw = fpath.read_bytes()
                manifest[rel_posix] = {
                    "sha256": sha256_hex(raw),
                    "size": len(raw),
                }

        return _tree_hash_from_manifest(manifest), manifest, skipped_sensitive

    def create_checkpoint(self, label: str = "") -> dict[str, Any]:
        """Snapshot the entire live workspace into content-addressed ObjectStore (0 disk writes in workspace)."""
        with self._lock:
            tree_hash, live_manifest, skipped_sensitive = self._scan_checkpoint_workspace()
            new_blobs = 0
            reused_blobs = 0
            total_bytes = 0
            dedup_bytes_saved = 0

            for rel_posix, meta in sorted(live_manifest.items()):
                sha = meta["sha256"]
                size = int(meta["size"])
                total_bytes += size
                if self.object_store.exists(sha):
                    reused_blobs += 1
                    dedup_bytes_saved += size
                else:
                    _, target = self._validate_rel_path(rel_posix)
                    stored_sha = self.object_store.put(target.read_bytes())
                    if stored_sha != sha:
                        raise CoWFileError(
                            "ERR_CHECKPOINT_DRIFT",
                            f"File '{rel_posix}' changed during checkpoint capture; retry.",
                            status=409,
                        )
                    new_blobs += 1

            checkpoint_id = f"chk_{uuid.uuid4().hex[:12]}"
            created_at = utc_now_iso()
            safe_label = self.secret_guard.redact_text(str(label or "").strip())
            record = {
                "checkpoint_id": checkpoint_id,
                "label": safe_label,
                "tree_hash": tree_hash,
                "file_count": len(live_manifest),
                "total_bytes": total_bytes,
                "manifest": live_manifest,
                "created_at": created_at,
            }
            self._checkpoints[checkpoint_id] = record
            if self._conn is not None:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO cow_checkpoints (
                        checkpoint_id, label, tree_hash, file_count, total_bytes, manifest_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        checkpoint_id,
                        safe_label,
                        tree_hash,
                        len(live_manifest),
                        total_bytes,
                        json.dumps(live_manifest, sort_keys=True),
                        created_at,
                    ),
                )
                self._conn.commit()
            return {
                "checkpoint_id": checkpoint_id,
                "label": safe_label,
                "tree_hash": tree_hash,
                "file_count": len(live_manifest),
                "total_bytes": total_bytes,
                "new_blobs_written": new_blobs,
                "reused_blobs": reused_blobs,
                "dedup_bytes_saved": dedup_bytes_saved,
                "skipped_sensitive_count": len(skipped_sensitive),
                "created_at": created_at,
            }

    def list_checkpoints(self) -> list[dict[str, Any]]:
        with self._lock:
            items = sorted(self._checkpoints.values(), key=lambda c: c["created_at"], reverse=True)
            return [
                {
                    "checkpoint_id": c["checkpoint_id"],
                    "label": c["label"],
                    "tree_hash": c["tree_hash"],
                    "file_count": c["file_count"],
                    "total_bytes": c["total_bytes"],
                    "created_at": c["created_at"],
                }
                for c in items
            ]

    def get_checkpoint(self, checkpoint_id: str) -> dict[str, Any]:
        with self._lock:
            chk = self._checkpoints.get(checkpoint_id)
            if chk is None:
                raise CoWFileError(
                    "ERR_CHECKPOINT_NOT_FOUND",
                    f"Checkpoint '{checkpoint_id}' not found.",
                    status=404,
                )
            return dict(chk)

    def preview_checkpoint_diff(self, checkpoint_id: str) -> dict[str, Any]:
        """Dry-run diff preview comparing live workspace against *checkpoint_id* (0 disk writes)."""
        with self._lock:
            chk = self.get_checkpoint(checkpoint_id)
            target_manifest: dict[str, dict[str, Any]] = chk["manifest"]
            live_tree_hash, live_manifest, _ = self._scan_checkpoint_workspace()

            all_paths = sorted(set(target_manifest.keys()) | set(live_manifest.keys()))
            files_to_delete: list[str] = []
            files_to_restore: list[str] = []
            files_to_recreate: list[str] = []
            diffs: list[dict[str, Any]] = []
            added_lines = 0
            removed_lines = 0

            for rel_posix in all_paths:
                chk_meta = target_manifest.get(rel_posix)
                live_meta = live_manifest.get(rel_posix)
                if chk_meta is not None and live_meta is not None and chk_meta["sha256"] == live_meta["sha256"]:
                    continue

                live_text = ""
                if live_meta is not None:
                    live_path = self.workspace_dir / rel_posix
                    live_text = live_path.read_bytes().decode("utf-8", errors="replace")

                chk_text = ""
                if chk_meta is not None:
                    chk_text = self.object_store.get(chk_meta["sha256"]).decode("utf-8", errors="replace")

                if chk_meta is None and live_meta is not None:
                    op_kind = "delete_extra"
                    files_to_delete.append(rel_posix)
                elif chk_meta is not None and live_meta is None:
                    op_kind = "recreate_deleted"
                    files_to_recreate.append(rel_posix)
                else:
                    op_kind = "restore_modified"
                    files_to_restore.append(rel_posix)

                diff_lines = list(
                    difflib.unified_diff(
                        live_text.splitlines(keepends=True),
                        chk_text.splitlines(keepends=True),
                        fromfile=f"live/{rel_posix}",
                        tofile=f"checkpoint/{rel_posix}",
                    )
                )
                for line in diff_lines:
                    if line.startswith("+") and not line.startswith("+++"):
                        added_lines += 1
                    elif line.startswith("-") and not line.startswith("---"):
                        removed_lines += 1

                diffs.append(
                    {
                        "op": op_kind,
                        "rel_path": rel_posix,
                        "live_sha": live_meta["sha256"] if live_meta else None,
                        "checkpoint_sha": chk_meta["sha256"] if chk_meta else None,
                        "unified_diff": "".join(diff_lines),
                    }
                )

            return {
                "checkpoint_id": checkpoint_id,
                "label": chk["label"],
                "checkpoint_tree_hash": chk["tree_hash"],
                "live_tree_hash": live_tree_hash,
                "clean": live_tree_hash == chk["tree_hash"],
                "files_to_delete": files_to_delete,
                "files_to_restore": files_to_restore,
                "files_to_recreate": files_to_recreate,
                "changed_file_count": len(diffs),
                "added_lines": added_lines,
                "removed_lines": removed_lines,
                "diffs": diffs,
            }

    def _apply_checkpoint_manifest(
        self,
        target_manifest: dict[str, dict[str, Any]],
        expected_tree_hash: str,
    ) -> dict[str, Any]:
        """Idempotently restore workspace to exact *target_manifest* with SHA-256 verification."""
        # Validate every target blob exists & passes SHA-256 integrity BEFORE mutating live disk
        for rel_posix, meta in sorted(target_manifest.items()):
            self._validate_rel_path(rel_posix)
            self.object_store.get(meta["sha256"])

        _, live_manifest, _ = self._scan_checkpoint_workspace()

        deleted_extra: list[str] = []
        for rel_posix in sorted(live_manifest.keys()):
            if rel_posix not in target_manifest:
                _, target = self._validate_rel_path(rel_posix)
                if target.exists():
                    self._assert_safe_workspace_mutation_target(target)
                    target.unlink()
                    deleted_extra.append(rel_posix)

        restored_files: list[dict[str, str]] = []
        skipped_unchanged = 0
        for rel_posix, meta in sorted(target_manifest.items()):
            live_meta = live_manifest.get(rel_posix)
            if live_meta is not None and live_meta["sha256"] == meta["sha256"]:
                skipped_unchanged += 1
                continue
            _, target = self._validate_rel_path(rel_posix)
            if target.exists():
                self._assert_safe_workspace_mutation_target(target)
            blob_bytes = self.object_store.get(meta["sha256"])
            _atomic_write_file(target, blob_bytes)
            disk_sha = sha256_hex(target.read_bytes())
            if disk_sha != meta["sha256"]:
                raise CoWFileError(
                    "ERR_ROLLBACK_SHA_MISMATCH",
                    f"Post-restore SHA mismatch for '{rel_posix}': expected {meta['sha256']}, got {disk_sha}.",
                    status=500,
                )
            restored_files.append({"rel_path": rel_posix, "verified_sha": disk_sha})

        pruned_dirs = self._prune_empty_dirs()
        restored_tree_hash, _, _ = self._scan_checkpoint_workspace()
        return {
            "deleted_extra": deleted_extra,
            "restored_files": restored_files,
            "skipped_unchanged": skipped_unchanged,
            "pruned_dirs": pruned_dirs,
            "expected_tree_hash": expected_tree_hash,
            "restored_tree_hash": restored_tree_hash,
            "tree_hash_verified": restored_tree_hash == expected_tree_hash,
        }

    def restore_checkpoint(self, checkpoint_id: str, *, dry_run: bool = False) -> dict[str, Any]:
        """Atomically roll back the workspace to *checkpoint_id* via WAL journal + SHA-256 verification."""
        with self._lock:
            chk = self.get_checkpoint(checkpoint_id)
            if dry_run:
                preview = self.preview_checkpoint_diff(checkpoint_id)
                return {**preview, "dry_run": True, "rolled_back": False}

            live_tree_hash, _, _ = self._scan_checkpoint_workspace()
            journal = self._open_journal(
                kind="checkpoint_restore",
                ref_id=checkpoint_id,
                state="RESTORING",
                pre_tree_hash=live_tree_hash,
                target_tree_hash=chk["tree_hash"],
                plan={
                    "checkpoint_id": checkpoint_id,
                    "target_tree_hash": chk["tree_hash"],
                    "manifest": chk["manifest"],
                },
            )
            result = self._apply_checkpoint_manifest(chk["manifest"], chk["tree_hash"])
            if not result["tree_hash_verified"]:
                raise CoWFileError(
                    "ERR_ROLLBACK_TREE_MISMATCH",
                    "Restored workspace tree hash did not match checkpoint tree hash.",
                    status=500,
                    details=result,
                )
            self._finish_journal(journal, "RESTORED")
            return {
                "checkpoint_id": checkpoint_id,
                "label": chk["label"],
                "dry_run": False,
                "rolled_back": True,
                "journal_id": journal["journal_id"],
                "pre_rollback_tree_hash": live_tree_hash,
                **result,
            }

    def recover_incomplete_journals(self) -> list[dict[str, Any]]:
        """Replay any incomplete WAL journals left behind by a mid-write crash."""
        with self._lock:
            recovered: list[dict[str, Any]] = []
            active_states = {"COMMITTING", "ROLLING_BACK", "RESTORING"}
            pending = [j for j in self._journals.values() if j["state"] in active_states]
            for entry in pending:
                kind = entry["kind"]
                if kind in ("branch_commit", "branch_rollback"):
                    rb = self._execute_3phase_rollback(entry["plan"])
                    if not rb["tree_hash_verified"]:
                        raise CoWFileError(
                            "ERR_CRASH_RECOVERY_FAILED",
                            f"Journal '{entry['journal_id']}' recovery failed tree-hash verification.",
                            status=500,
                            details=rb,
                        )
                    final_state = "RECOVERED_ROLLED_BACK"
                    self._finish_journal(entry, final_state)
                    recovered.append(
                        {
                            "journal_id": entry["journal_id"],
                            "kind": kind,
                            "ref_id": entry["ref_id"],
                            "recovery_state": final_state,
                            "tree_hash_verified": rb["tree_hash_verified"],
                            "restored_tree_hash": rb["restored_tree_hash"],
                        }
                    )
                elif kind == "checkpoint_restore":
                    plan = entry["plan"]
                    res = self._apply_checkpoint_manifest(plan["manifest"], plan["target_tree_hash"])
                    if not res["tree_hash_verified"]:
                        raise CoWFileError(
                            "ERR_CRASH_RECOVERY_FAILED",
                            f"Checkpoint restore journal '{entry['journal_id']}' failed tree-hash verification.",
                            status=500,
                            details=res,
                        )
                    final_state = "RECOVERED_RESTORED"
                    self._finish_journal(entry, final_state)
                    recovered.append(
                        {
                            "journal_id": entry["journal_id"],
                            "kind": kind,
                            "ref_id": entry["ref_id"],
                            "recovery_state": final_state,
                            "tree_hash_verified": res["tree_hash_verified"],
                            "restored_tree_hash": res["restored_tree_hash"],
                        }
                    )
            return recovered

    def list_workspace_files(self) -> list[dict[str, Any]]:
        with self._lock:
            _, manifest = compute_workspace_tree_hash(self.workspace_dir)
            return [
                {"rel_path": rel, "sha256": meta["sha256"], "size": meta["size"]}
                for rel, meta in sorted(manifest.items())
            ]
