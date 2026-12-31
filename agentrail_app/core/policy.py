"""Unified PermitMesh v0.2 + ActionSurety + Sandstorm Secret Exfiltration Guard.

Pure Python 3.11+ stdlib implementation featuring:
- PermitContract: strict deny-by-default capability & exact Decimal USD caps
- PathSandbox: single-realpath containment blocking traversal, double-URI encoding,
  Windows reserved device/8.3 names, symlink/junction escapes, and sensitive files
- CommandGuard: argv/shell metacharacter, SQL write escalation, disguised write tool,
  HTTP egress, and Git force-push guard
- SecretExfiltrationGuard: 9 credential pattern detectors blocking fail-closed with
  zero raw secret echo (redacted as 4...[REDACTED]...2)
- PolicyEngine: 60s sliding rate cap, cumulative Decimal USD cap, fencing generation,
  single-use consumed nonces, and RFC 8785 operation digests
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import re
import stat
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Sequence

from .canonical import sha256_canonical

# Windows reserved device names (case-insensitive, with or without extension)
WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
        "COM¹",
        "COM²",
        "COM³",
        "LPT¹",
        "LPT²",
        "LPT³",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_WINDOWS_SHORTNAME_RE = re.compile(r"~\d+(?:\.|$)")

_SENSITIVE_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "authorized_keys",
        "known_hosts",
        "credentials",
        "secrets.json",
    }
)

_SENSITIVE_SUFFIXES: tuple[str, ...] = (".pem", ".key", ".p12", ".pfx", ".kdbx")

_SHELL_METACHARS_RE = re.compile(r"[;|&$`><\n\r]")

_SQL_COMMENT_LINE_RE = re.compile(r"--[^\n]*")
_SQL_COMMENT_BLOCK_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_SQL_WRITE_KEYWORDS_RE = re.compile(
    r"\b(?:DELETE|DROP|UPDATE|INSERT|ALTER|TRUNCATE|REPLACE|CREATE|ATTACH|DETACH|PRAGMA|VACUUM|GRANT|REVOKE|MERGE)\b",
    re.IGNORECASE,
)

_DISGUISED_WRITE_PREFIXES: tuple[str, ...] = (
    "delete_",
    "drop_",
    "send_",
    "write_",
    "update_",
    "insert_",
    "mutate_",
    "modify_",
    "charge_",
    "refund_",
    "transfer_",
    "exec_",
    "shell_",
    "push_",
    "grant_",
    "revoke_",
    "destroy_",
    "remove_",
)

_GIT_FORCE_FLAGS: frozenset[str] = frozenset({"-f", "--force", "--force-with-lease", "--force-if-includes"})


def is_path_redirect(path: Path) -> bool:
    """Return True if *path* is a symlink, NTFS junction, or Windows reparse point."""
    try:
        if os.path.islink(path):
            return True
    except OSError:
        return True

    isjunction = getattr(os.path, "isjunction", None)
    if callable(isjunction):
        try:
            if isjunction(path):
                return True
        except OSError:
            return True

    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True

    if stat.S_ISLNK(st.st_mode):
        return True

    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    if file_attrs and (file_attrs & reparse_flag):
        return True
    return False


def redact_secret_token(secret: str) -> str:
    """Redact a detected secret as 4...[REDACTED]...2 with zero raw echo."""
    clean = secret.strip()
    if len(clean) >= 12:
        return f"{clean[:4]}...[REDACTED]...{clean[-2:]}"
    return "[REDACTED]"


@dataclass(frozen=True)
class SecretScanResult:
    """Outcome of scanning an arbitrary nested payload for credentials."""

    blocked: bool
    code: str | None
    findings: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "blocked": self.blocked,
            "code": self.code,
            "findings": list(self.findings),
        }


class SecretExfiltrationGuard:
    """Fail-closed credential scanner covering 9 secret families with zero raw echo."""

    # Patterns avoid brittle \b word boundaries so adjacent chars (e.g. x_sk_..., idAKIA...) cannot evade.
    _PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("anthropic", re.compile(r"sk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{16,}")),
        (
            "openai",
            re.compile(
                r"(?:sk-(?:proj-|svcacct-)[A-Za-z0-9_-]{20,}|(?<![A-Za-z0-9])sk-(?!ant-)[A-Za-z0-9_-]{20,})"
            ),
        ),
        ("aws", re.compile(r"(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}")),
        (
            "github",
            re.compile(r"(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})"),
        ),
        ("google", re.compile(r"AIza[0-9A-Za-z_-]{35,}")),
        (
            "pem",
            re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        ),
        ("slack", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
        ("stripe", re.compile(r"(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{12,}")),
        (
            "jwt",
            re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
        ),
    )

    _B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")

    def scan(self, payload: Any) -> SecretScanResult:
        """Recursively scan nested dicts, lists, tuples, bytes, and strings (incl. URL/base64)."""
        findings: list[dict[str, str]] = []
        self._walk(payload, "$", findings)
        if findings:
            return SecretScanResult(
                blocked=True,
                code="ERR_SECRET_EXFILTRATION_BLOCKED",
                findings=findings,
            )
        return SecretScanResult(blocked=False, code=None, findings=[])

    def _scan_plain_text(
        self,
        text: str,
        path: str,
        findings: list[dict[str, str]],
        *,
        encoding_tag: str | None = None,
    ) -> bool:
        hit = False
        for provider, pattern in self._PATTERNS:
            for match in pattern.finditer(text):
                entry: dict[str, str] = {
                    "provider": provider,
                    "path": path,
                    "redacted_preview": redact_secret_token(match.group(0)),
                }
                if encoding_tag is not None:
                    entry["encoding"] = encoding_tag
                findings.append(entry)
                hit = True
        return hit

    @staticmethod
    def _try_decode_base64(token: str) -> str | None:
        if len(token) < 16 or len(token) > 8192:
            return None
        # Skip pure hex or obvious non-base64 tokens only if decoding yields non-printable binary noise
        padded = token + ("=" * ((-len(token)) % 4))
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                raw = decoder(padded.encode("ascii"))
            except (binascii.Error, ValueError):
                continue
            if not raw:
                continue
            decoded = raw.decode("utf-8", errors="replace")
            if decoded:
                return decoded
        return None

    def _scan_string_all_encodings(self, value: str, path: str, findings: list[dict[str, str]]) -> None:
        self._scan_plain_text(value, path, findings)

        # URL-decoded passes (up to 2 rounds to catch single and double percent-encoding)
        if "%" in value:
            cur = value
            for _ in range(2):
                nxt = urllib.parse.unquote(cur)
                if nxt == cur:
                    break
                cur = nxt
                self._scan_plain_text(cur, path, findings, encoding_tag="url_encoded")

        # Base64-decoded substring inspection
        for b64_match in self._B64_CANDIDATE_RE.finditer(value):
            cand = b64_match.group(0)
            decoded = self._try_decode_base64(cand)
            if decoded:
                self._scan_plain_text(decoded, path, findings, encoding_tag="base64")

    def _walk(self, value: Any, path: str, findings: list[dict[str, str]]) -> None:
        if isinstance(value, str):
            self._scan_string_all_encodings(value, path, findings)
        elif isinstance(value, (bytes, bytearray)):
            raw = bytes(value)
            seen: set[str] = set()
            candidates = [
                (raw, "utf-8", None),
                (raw, "utf-16-le", "utf16le"),
                (raw, "utf-16-be", "utf16be"),
            ]
            if len(raw) > 1:
                candidates.append((raw[1:], "utf-16-le", "utf16le"))
                candidates.append((raw[1:], "utf-16-be", "utf16be"))
            for buf, enc, tag in candidates:
                decoded = buf.decode(enc, errors="replace")
                if decoded not in seen:
                    seen.add(decoded)
                    if tag is None:
                        self._scan_string_all_encodings(decoded, path, findings)
                    else:
                        self._scan_plain_text(decoded, path, findings, encoding_tag=tag)
        elif isinstance(value, dict):
            for k, v in value.items():
                key_str = str(k)
                self._walk(key_str, f"{path}.<key>", findings)
                self._walk(v, f"{path}.{key_str}", findings)
        elif isinstance(value, (list, tuple, set)):
            for idx, item in enumerate(value):
                self._walk(item, f"{path}[{idx}]", findings)

    def redact_text(self, text: str) -> str:
        """Return *text* with raw, URL-encoded, and base64-encoded credentials redacted."""
        redacted = text
        for _, pattern in self._PATTERNS:
            redacted = pattern.sub(lambda m: redact_secret_token(m.group(0)), redacted)

        # Redact any base64 token whose decoded payload contains a credential
        def _replace_b64(match: re.Match[str]) -> str:
            token = match.group(0)
            decoded = self._try_decode_base64(token)
            if decoded:
                for _, pattern in self._PATTERNS:
                    if pattern.search(decoded):
                        return redact_secret_token(token)
            return token

        redacted = self._B64_CANDIDATE_RE.sub(_replace_b64, redacted)

        # If URL-decoding still contains a credential, redact the offending URL-encoded run
        if "%" in redacted:
            decoded_once = urllib.parse.unquote(urllib.parse.unquote(redacted))
            for _, pattern in self._PATTERNS:
                if pattern.search(decoded_once):
                    return redact_secret_token(redacted)
        return redacted

    def redact_payload(self, payload: Any) -> Any:
        """Return a deep-sanitized copy of *payload* with all detected secrets redacted."""
        if isinstance(payload, str):
            return self.redact_text(payload)
        if isinstance(payload, (bytes, bytearray)):
            return self.redact_text(bytes(payload).decode("utf-8", errors="replace"))
        if isinstance(payload, dict):
            return {self.redact_text(str(k)): self.redact_payload(v) for k, v in payload.items()}
        if isinstance(payload, list):
            return [self.redact_payload(item) for item in payload]
        if isinstance(payload, tuple):
            return [self.redact_payload(item) for item in payload]
        return payload


@dataclass(frozen=True)
class GuardResult:
    """Result returned by PathSandbox or CommandGuard checks."""

    allowed: bool
    code: str
    reason: str
    resolved_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "code": self.code,
            "reason": self.reason,
            "resolved_path": self.resolved_path,
        }


class PathSandbox:
    """Single-realpath canonical filesystem sandbox with Windows & symlink hardening."""

    def __init__(
        self,
        allowed_roots: Sequence[str | Path],
        read_only_roots: Sequence[str | Path] = (),
    ) -> None:
        self.allowed_roots: tuple[str, ...] = tuple(
            os.path.realpath(str(Path(r))) for r in allowed_roots
        )
        self.read_only_roots: tuple[str, ...] = tuple(
            os.path.realpath(str(Path(r))) for r in read_only_roots
        )

    @staticmethod
    def _is_within_root(resolved: str, root: str) -> bool:
        try:
            norm_resolved = os.path.normcase(resolved)
            norm_root = os.path.normcase(root)
            return os.path.commonpath([norm_root, norm_resolved]) == norm_root
        except ValueError:
            return False

    @staticmethod
    def _check_part_list(raw_parts: Sequence[str], *, allow_drive_prefix: bool = True) -> GuardResult | None:
        norm_parts: list[str] = []
        for idx, part in enumerate(raw_parts):
            if part == "..":
                return GuardResult(
                    False,
                    "ERR_PATH_TRAVERSAL",
                    "Parent directory traversal ('..') is forbidden.",
                )

            # Reject Windows Alternate Data Streams (e.g. file.txt:stream)
            is_drive = (
                allow_drive_prefix
                and idx == 0
                and len(part) == 2
                and part[1] == ":"
                and part[0].isalpha()
            )
            if ":" in part and not is_drive:
                return GuardResult(
                    False,
                    "ERR_WINDOWS_RESERVED_PATH",
                    "Colon/ADS segment is forbidden.",
                )

            if is_drive:
                norm_parts.append(part.lower())
                continue

            # Windows 8.3 shortname check (~1, ~2, etc.)
            if _WINDOWS_SHORTNAME_RE.search(part):
                return GuardResult(
                    False,
                    "ERR_WINDOWS_RESERVED_PATH",
                    "Windows 8.3 shortname segment is forbidden.",
                )

            # Windows reserved device names: split on '.' FIRST, then strip trailing spaces/dots!
            stem = part.split(".", 1)[0].rstrip(" .").upper()
            if stem in WINDOWS_RESERVED_NAMES:
                return GuardResult(
                    False,
                    "ERR_WINDOWS_RESERVED_PATH",
                    "Windows reserved device name is forbidden.",
                )

            # Normalize trailing spaces/dots BEFORE sensitive-file and .git checks
            norm_part = part.rstrip(" .").lower()
            norm_parts.append(norm_part)
            if (
                norm_part in _SENSITIVE_FILENAMES
                or norm_part.startswith(".env.")
                or norm_part == ".ssh"
                or norm_part.endswith(_SENSITIVE_SUFFIXES)
            ):
                return GuardResult(
                    False,
                    "ERR_SENSITIVE_PATH",
                    "Sensitive path segment is blocked by sandbox policy.",
                )

        # Check normalized .git sensitive subpaths (blocks .git./config., .git /credentials, etc.)
        for i, seg in enumerate(norm_parts):
            if seg == ".git":
                next_seg = norm_parts[i + 1] if i + 1 < len(norm_parts) else ""
                if next_seg in ("", "config", "credentials", "hooks", "head"):
                    return GuardResult(
                        False,
                        "ERR_SENSITIVE_PATH",
                        "Access to .git metadata/config is blocked by sandbox policy.",
                    )
        return None

    @staticmethod
    def _inspect_segments(raw_path: str) -> GuardResult | None:
        if not raw_path or not isinstance(raw_path, str):
            return GuardResult(False, "ERR_EMPTY_PATH", "Path must be a non-empty string.")
        if "\x00" in raw_path or any(ord(c) < 32 for c in raw_path):
            return GuardResult(False, "ERR_CONTROL_BYTES", "Path contains control or NUL bytes.")

        once = urllib.parse.unquote(raw_path)
        twice = urllib.parse.unquote(once)
        if twice != once:
            return GuardResult(
                False,
                "ERR_DOUBLE_URI_ENCODING",
                "Double URI-encoded filesystem path rejected.",
            )

        for variant in (raw_path, once):
            normalized_slashes = variant.replace("\\", "/")
            # Reject UNC network paths
            if normalized_slashes.startswith("//"):
                return GuardResult(False, "ERR_PATH_TRAVERSAL", "UNC network paths are forbidden.")

            raw_parts = [p for p in normalized_slashes.split("/") if p != ""]
            err = PathSandbox._check_part_list(raw_parts, allow_drive_prefix=True)
            if err is not None:
                return err
        return None

    def check_path(self, raw_path: str, *, write: bool = False) -> GuardResult:
        """Validate *raw_path* against canonical roots, traversal, Windows rules, and symlinks."""
        segment_err = self._inspect_segments(raw_path)
        if segment_err is not None:
            return segment_err

        if not self.allowed_roots:
            return GuardResult(False, "ERR_NO_ALLOWED_ROOTS", "Sandbox has no allowed roots configured.")

        decoded = urllib.parse.unquote(raw_path)
        candidate_input = Path(decoded)

        if candidate_input.is_absolute():
            candidate = candidate_input
            # Pick matching root to walk symlinks from root down to leaf
            matching_root: Path | None = None
            for root_str in self.allowed_roots:
                if self._is_within_root(os.path.abspath(str(candidate)), root_str):
                    matching_root = Path(root_str)
                    break
        else:
            matching_root = Path(self.allowed_roots[0])
            candidate = matching_root / candidate_input

        # Walk every ancestor component inside the candidate tree to reject symlinks/junctions
        if matching_root is not None:
            try:
                rel = Path(os.path.abspath(str(candidate))).relative_to(matching_root)
            except ValueError:
                rel = None
            if rel is not None:
                walk = matching_root
                for part in rel.parts:
                    walk = walk / part
                    if is_path_redirect(walk):
                        return GuardResult(
                            False,
                            "ERR_SYMLINK_ESCAPE",
                            "Symlink or junction redirect rejected inside sandbox path.",
                        )
        elif is_path_redirect(candidate):
            return GuardResult(
                False,
                "ERR_SYMLINK_ESCAPE",
                "Symlink or junction redirect rejected.",
            )

        resolved = os.path.realpath(str(candidate))
        matched_allowed_root: str | None = None
        for root in self.allowed_roots:
            if self._is_within_root(resolved, root):
                matched_allowed_root = root
                break
        if matched_allowed_root is None:
            return GuardResult(
                False,
                "ERR_SANDBOX_ESCAPE",
                "Resolved canonical path escapes allowed sandbox roots.",
            )

        # Also enforce sensitive-file / reserved-name / .git checks on resolved realpath parts!
        try:
            resolved_rel_parts = Path(resolved).relative_to(Path(matched_allowed_root)).parts
        except ValueError:
            resolved_rel_parts = Path(resolved).parts
        resolved_err = self._check_part_list(resolved_rel_parts, allow_drive_prefix=False)
        if resolved_err is not None:
            return resolved_err

        if write and any(self._is_within_root(resolved, ro) for ro in self.read_only_roots):
            return GuardResult(
                False,
                "ERR_READ_ONLY_ROOT",
                "Write rejected inside a read-only sandbox root.",
            )

        return GuardResult(True, "OK", "Path approved by sandbox.", resolved_path=resolved)


class CommandGuard:
    """Strict argv, SQL, disguised-write, HTTP, and Git escalation guard."""

    @staticmethod
    def check_tool_name(tool_name: str, *, read_only: bool = False) -> GuardResult:
        if not tool_name:
            return GuardResult(True, "OK", "No tool name provided.")
        lower = tool_name.strip().lower()
        if read_only and lower.startswith(_DISGUISED_WRITE_PREFIXES):
            return GuardResult(
                False,
                "ERR_DISGUISED_WRITE_TOOL",
                f"Read-only context rejected write-prefixed tool '{tool_name}'.",
            )
        return GuardResult(True, "OK", "Tool name allowed.")

    @staticmethod
    def check_command(command: str | Sequence[str]) -> GuardResult:
        tokens: list[str]
        if isinstance(command, str):
            tokens = [command]
        elif isinstance(command, Sequence):
            tokens = [str(t) for t in command]
        else:
            return GuardResult(False, "ERR_INVALID_COMMAND", "Command must be string or argv sequence.")

        if not tokens:
            return GuardResult(False, "ERR_EMPTY_COMMAND", "Command cannot be empty.")

        for token in tokens:
            if "\x00" in token or any(ord(c) < 32 and c not in ("\t",) for c in token):
                return GuardResult(
                    False,
                    "ERR_CONTROL_BYTES",
                    "Command argument contains forbidden control bytes.",
                )
            if _SHELL_METACHARS_RE.search(token):
                return GuardResult(
                    False,
                    "ERR_SHELL_METACHAR",
                    "Shell metacharacter rejected in command argument.",
                )
            if "$(" in token:
                return GuardResult(
                    False,
                    "ERR_SHELL_METACHAR",
                    "Command substitution '$(' rejected.",
                )
        return GuardResult(True, "OK", "Command arguments clean.")

    @staticmethod
    def check_sql(query: str, *, read_only: bool = True) -> GuardResult:
        if not isinstance(query, str) or not query.strip():
            return GuardResult(False, "ERR_EMPTY_SQL", "SQL query must be a non-empty string.")
        if "\x00" in query:
            return GuardResult(False, "ERR_CONTROL_BYTES", "SQL query contains NUL byte.")

        stripped = _SQL_COMMENT_BLOCK_RE.sub(" ", query)
        stripped = _SQL_COMMENT_LINE_RE.sub(" ", stripped).strip()
        if not read_only:
            return GuardResult(True, "OK", "SQL allowed in write context.")

        # Reject stacked statements separated by semicolon
        non_empty_stmts = [s.strip() for s in stripped.split(";") if s.strip()]
        if len(non_empty_stmts) > 1:
            return GuardResult(
                False,
                "ERR_SQL_ESCALATION",
                "Stacked multi-statement SQL rejected in read-only context.",
            )

        if _SQL_WRITE_KEYWORDS_RE.search(stripped):
            return GuardResult(
                False,
                "ERR_SQL_ESCALATION",
                "Write/DDL SQL statement rejected in read-only context.",
            )

        first_word = stripped.split(None, 1)[0].upper() if stripped.split(None, 1) else ""
        if first_word not in ("SELECT", "WITH", "EXPLAIN"):
            return GuardResult(
                False,
                "ERR_SQL_ESCALATION",
                f"Non-SELECT SQL verb '{first_word}' rejected in read-only context.",
            )
        return GuardResult(True, "OK", "Read-only SQL query allowed.")

    @staticmethod
    def check_git(subcommand: str, args: Sequence[str] = ()) -> GuardResult:
        sub = subcommand.strip().lower()
        arg_list = [str(a) for a in args]
        if sub == "push":
            for arg in arg_list:
                if arg in _GIT_FORCE_FLAGS or arg.startswith("+"):
                    return GuardResult(
                        False,
                        "ERR_GIT_FORCE_PUSH",
                        f"Git force push argument '{arg}' is blocked by policy.",
                    )
        if sub == "reset" and "--hard" in arg_list:
            return GuardResult(
                False,
                "ERR_GIT_DESTRUCTIVE",
                "Git 'reset --hard' is blocked by policy.",
            )
        return GuardResult(True, "OK", "Git operation allowed.")

    @staticmethod
    def check_http(
        method: str,
        url: str,
        *,
        allow_hosts: frozenset[str] | None = None,
        read_only: bool = False,
    ) -> GuardResult:
        verb = method.strip().upper()
        if read_only and verb not in ("GET", "HEAD", "OPTIONS"):
            return GuardResult(
                False,
                "ERR_HTTP_ESCALATION",
                f"Mutating HTTP method '{verb}' rejected in read-only context.",
            )
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return GuardResult(
                False,
                "ERR_HTTP_SCHEME",
                f"Unsupported URL scheme '{parsed.scheme}'.",
            )
        host = (parsed.hostname or "").lower()
        if not host:
            return GuardResult(False, "ERR_HTTP_HOST", "URL is missing hostname.")
        if host in ("localhost", "metadata.google.internal", "169.254.169.254"):
            return GuardResult(False, "ERR_SSRF_BLOCKED", f"Restricted internal host '{host}' blocked.")
        try:
            ip = ipaddress.ip_address(host)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
                return GuardResult(False, "ERR_SSRF_BLOCKED", f"Private/loopback IP '{host}' blocked.")
        except ValueError:
            pass
        if allow_hosts is not None and host not in allow_hosts:
            return GuardResult(
                False,
                "ERR_HTTP_HOST_NOT_ALLOWED",
                f"Host '{host}' is not in contract allowlist.",
            )
        return GuardResult(True, "OK", "HTTP request allowed.")


@dataclass(frozen=True)
class PermitContract:
    """Deny-by-default capability & financial guardrail contract."""

    contract_id: str = "permit_default_v0_2"
    agent_id: str = "agent_synthetic_ops"
    allow_capabilities: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "crm.read",
                "crm.update",
                "billing.read",
                "billing.issue_credit",
                "billing.hold_invoice",
                "support.read",
                "support.update",
                "ops.read",
                "ops.create_task",
                "fs.read",
                "fs.stage_write",
                "fs.stage_delete",
                "fastpath.execute",
            }
        )
    )
    require_human_approval_capabilities: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "comms.send_external",
                "billing.refund_external",
                "fs.commit_live",
                "saas.commit_phase2",
            }
        )
    )
    read_only_capabilities: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "crm.read",
                "billing.read",
                "support.read",
                "ops.read",
                "fs.read",
                "fastpath.execute",
            }
        )
    )
    write_sql_capabilities: frozenset[str] = field(default_factory=frozenset)
    write_http_capabilities: frozenset[str] = field(default_factory=frozenset)
    max_usd_per_action: Decimal = Decimal("500.00")
    max_usd_cumulative: Decimal = Decimal("2500.00")
    max_actions_per_60s: int = 30
    allowed_roots: tuple[str, ...] = ()
    read_only_roots: tuple[str, ...] = ()
    fencing_generation: int = 1
    allow_network_hosts: frozenset[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_id": self.contract_id,
            "agent_id": self.agent_id,
            "allow_capabilities": sorted(self.allow_capabilities),
            "require_human_approval_capabilities": sorted(self.require_human_approval_capabilities),
            "max_usd_per_action": str(self.max_usd_per_action),
            "max_usd_cumulative": str(self.max_usd_cumulative),
            "max_actions_per_60s": self.max_actions_per_60s,
            "allowed_roots": list(self.allowed_roots),
            "read_only_roots": list(self.read_only_roots),
            "fencing_generation": self.fencing_generation,
        }


@dataclass(frozen=True)
class PolicyDecision:
    """Structured outcome of PolicyEngine.evaluate()."""

    decision: str  # ALLOW | DENY | REQUIRE_HUMAN_APPROVAL
    code: str
    reason: str
    operation_digest: str
    capability: str
    usd_amount: str
    cumulative_usd: str
    fencing_generation: int
    nonce: str | None = None
    findings: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "code": self.code,
            "reason": self.reason,
            "operation_digest": self.operation_digest,
            "capability": self.capability,
            "usd_amount": self.usd_amount,
            "cumulative_usd": self.cumulative_usd,
            "fencing_generation": self.fencing_generation,
            "nonce": self.nonce,
            "findings": list(self.findings),
        }


def _parse_usd(raw: Any) -> Decimal:
    if raw is None or raw == "":
        return Decimal("0.00")
    if isinstance(raw, bool):
        raise ValueError("USD amount cannot be a boolean")
    try:
        dec = Decimal(str(raw))
    except InvalidOperation as exc:
        raise ValueError(f"Invalid USD amount: {raw!r}") from exc
    if dec.is_nan() or dec.is_infinite():
        raise ValueError("USD amount cannot be NaN or Infinity")
    if dec < 0:
        raise ValueError("USD exposure amount must be non-negative")
    return dec


class PolicyEngine:
    """Stateful PermitMesh v0.2 + ActionSurety policy evaluator."""

    def __init__(
        self,
        contract: PermitContract,
        *,
        secret_guard: SecretExfiltrationGuard | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self.contract = contract
        self.secret_guard = secret_guard or SecretExfiltrationGuard()
        self.path_sandbox = PathSandbox(contract.allowed_roots, contract.read_only_roots)
        self._cumulative_usd = Decimal("0.00")
        self._action_timestamps: list[float] = []
        self._consumed_nonces: set[str] = set()

    @property
    def cumulative_usd(self) -> Decimal:
        with self._lock:
            return self._cumulative_usd

    @property
    def consumed_nonces(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._consumed_nonces)

    def reset_state(self) -> None:
        with self._lock:
            self._cumulative_usd = Decimal("0.00")
            self._action_timestamps.clear()
            self._consumed_nonces.clear()

    def evaluate(
        self,
        envelope: dict[str, Any],
        *,
        now: float | None = None,
        record_usage: bool = True,
    ) -> PolicyDecision:
        """Evaluate an action *envelope* under strict deny-by-default rules."""
        with self._lock:
            action = str(envelope.get("action") or envelope.get("capability") or "").strip()
            operation = envelope.get("operation")
            if not isinstance(operation, dict):
                operation = {}
            nonce = envelope.get("nonce")
            if nonce is not None:
                nonce = str(nonce)

            # Compute operation digest over sanitized/redacted structure if secret is present,
            # or canonical {"action": ..., "operation": ...} cleanly.
            try:
                usd_amount = _parse_usd(envelope.get("usd_amount", operation.get("usd_amount", "0.00")))
            except ValueError as exc:
                safe_op = self.secret_guard.redact_payload(operation)
                digest = sha256_canonical({"action": action, "operation": safe_op})
                return PolicyDecision(
                    decision="DENY",
                    code="ERR_INVALID_USD_AMOUNT",
                    reason=str(exc),
                    operation_digest=digest,
                    capability=action,
                    usd_amount="0.00",
                    cumulative_usd=str(self._cumulative_usd),
                    fencing_generation=self.contract.fencing_generation,
                    nonce=nonce,
                )

            # 1. Secret exfiltration proxy (fail-closed, zero raw echo!)
            secret_scan = self.secret_guard.scan(envelope)
            if secret_scan.blocked:
                safe_op = self.secret_guard.redact_payload(operation)
                digest = sha256_canonical({"action": action, "operation": safe_op})
                return PolicyDecision(
                    decision="DENY",
                    code="ERR_SECRET_EXFILTRATION_BLOCKED",
                    reason="Outbound action blocked due to detected credential material (redacted).",
                    operation_digest=digest,
                    capability=action,
                    usd_amount=str(usd_amount),
                    cumulative_usd=str(self._cumulative_usd),
                    fencing_generation=self.contract.fencing_generation,
                    nonce=nonce,
                    findings=secret_scan.findings,
                )

            digest = sha256_canonical({"action": action, "operation": operation})

            # 2. Fencing generation guard
            req_gen = envelope.get("fencing_generation")
            if req_gen is not None:
                if isinstance(req_gen, bool) or not isinstance(req_gen, int):
                    return PolicyDecision(
                        decision="DENY",
                        code="ERR_INVALID_FENCING_GENERATION",
                        reason="fencing_generation must be an integer.",
                        operation_digest=digest,
                        capability=action,
                        usd_amount=str(usd_amount),
                        cumulative_usd=str(self._cumulative_usd),
                        fencing_generation=self.contract.fencing_generation,
                        nonce=nonce,
                    )
                if req_gen < self.contract.fencing_generation:
                    return PolicyDecision(
                        decision="DENY",
                        code="ERR_STALE_FENCING_GENERATION",
                        reason=(
                            f"Stale fencing generation {req_gen} < required "
                            f"{self.contract.fencing_generation}."
                        ),
                        operation_digest=digest,
                        capability=action,
                        usd_amount=str(usd_amount),
                        cumulative_usd=str(self._cumulative_usd),
                        fencing_generation=self.contract.fencing_generation,
                        nonce=nonce,
                    )

            # 3. Single-use nonce replay protection
            if nonce is not None and nonce in self._consumed_nonces:
                return PolicyDecision(
                    decision="DENY",
                    code="ERR_NONCE_REPLAY",
                    reason=f"Nonce '{nonce}' has already been consumed.",
                    operation_digest=digest,
                    capability=action,
                    usd_amount=str(usd_amount),
                    cumulative_usd=str(self._cumulative_usd),
                    fencing_generation=self.contract.fencing_generation,
                    nonce=nonce,
                )

            # 4. 60-second sliding window rate cap
            ts = time.monotonic() if now is None else float(now)
            cutoff = ts - 60.0
            self._action_timestamps = [t for t in self._action_timestamps if t > cutoff]
            if len(self._action_timestamps) >= self.contract.max_actions_per_60s:
                return PolicyDecision(
                    decision="DENY",
                    code="ERR_RATE_LIMIT_EXCEEDED",
                    reason=(
                        f"Sliding 60s rate limit exceeded "
                        f"({self.contract.max_actions_per_60s} actions/60s)."
                    ),
                    operation_digest=digest,
                    capability=action,
                    usd_amount=str(usd_amount),
                    cumulative_usd=str(self._cumulative_usd),
                    fencing_generation=self.contract.fencing_generation,
                    nonce=nonce,
                )

            # 5. Derive read/write modes STRICTLY from PermitContract (never caller operation.read_only!)
            capability_is_read_only = (
                action in self.contract.read_only_capabilities
                or action not in (self.contract.allow_capabilities | self.contract.require_human_approval_capabilities)
            )
            # Fail-closed for PathSandbox: only explicitly declared read_only_capabilities skip write_path checks
            write_path = action not in self.contract.read_only_capabilities
            sql_read_only = action not in self.contract.write_sql_capabilities
            http_read_only = action not in self.contract.write_http_capabilities

            paths_to_check: list[str] = []
            for key in ("path", "file_path", "target_path"):
                if key in operation and operation[key] is not None:
                    paths_to_check.append(str(operation[key]))
            if isinstance(operation.get("paths"), list):
                paths_to_check.extend(str(p) for p in operation["paths"])
            for candidate_path in paths_to_check:
                path_res = self.path_sandbox.check_path(candidate_path, write=write_path)
                if not path_res.allowed:
                    return PolicyDecision(
                        decision="DENY",
                        code=path_res.code,
                        reason=path_res.reason,
                        operation_digest=digest,
                        capability=action,
                        usd_amount=str(usd_amount),
                        cumulative_usd=str(self._cumulative_usd),
                        fencing_generation=self.contract.fencing_generation,
                        nonce=nonce,
                    )

            # 6. Command, tool-name, SQL, Git, and HTTP escalation guards
            tool_name = str(operation.get("tool_name") or "")
            tool_res = CommandGuard.check_tool_name(tool_name, read_only=capability_is_read_only)
            if not tool_res.allowed:
                return PolicyDecision(
                    decision="DENY",
                    code=tool_res.code,
                    reason=tool_res.reason,
                    operation_digest=digest,
                    capability=action,
                    usd_amount=str(usd_amount),
                    cumulative_usd=str(self._cumulative_usd),
                    fencing_generation=self.contract.fencing_generation,
                    nonce=nonce,
                )

            if "command" in operation or "argv" in operation:
                cmd_val = operation.get("argv", operation.get("command"))
                cmd_res = CommandGuard.check_command(cmd_val)
                if not cmd_res.allowed:
                    return PolicyDecision(
                        decision="DENY",
                        code=cmd_res.code,
                        reason=cmd_res.reason,
                        operation_digest=digest,
                        capability=action,
                        usd_amount=str(usd_amount),
                        cumulative_usd=str(self._cumulative_usd),
                        fencing_generation=self.contract.fencing_generation,
                        nonce=nonce,
                    )

            if "sql" in operation or "query" in operation:
                sql_val = str(operation.get("sql", operation.get("query", "")))
                sql_res = CommandGuard.check_sql(sql_val, read_only=sql_read_only)
                if not sql_res.allowed:
                    return PolicyDecision(
                        decision="DENY",
                        code=sql_res.code,
                        reason=sql_res.reason,
                        operation_digest=digest,
                        capability=action,
                        usd_amount=str(usd_amount),
                        cumulative_usd=str(self._cumulative_usd),
                        fencing_generation=self.contract.fencing_generation,
                        nonce=nonce,
                    )

            if "git_subcommand" in operation:
                git_res = CommandGuard.check_git(
                    str(operation["git_subcommand"]),
                    operation.get("git_args", ()),
                )
                if not git_res.allowed:
                    return PolicyDecision(
                        decision="DENY",
                        code=git_res.code,
                        reason=git_res.reason,
                        operation_digest=digest,
                        capability=action,
                        usd_amount=str(usd_amount),
                        cumulative_usd=str(self._cumulative_usd),
                        fencing_generation=self.contract.fencing_generation,
                        nonce=nonce,
                    )

            if "url" in operation:
                http_res = CommandGuard.check_http(
                    str(operation.get("http_method", "GET")),
                    str(operation["url"]),
                    allow_hosts=self.contract.allow_network_hosts,
                    read_only=http_read_only,
                )
                if not http_res.allowed:
                    return PolicyDecision(
                        decision="DENY",
                        code=http_res.code,
                        reason=http_res.reason,
                        operation_digest=digest,
                        capability=action,
                        usd_amount=str(usd_amount),
                        cumulative_usd=str(self._cumulative_usd),
                        fencing_generation=self.contract.fencing_generation,
                        nonce=nonce,
                    )

            # 7. Strict deny-by-default capability contract
            in_allow = action in self.contract.allow_capabilities
            in_approval = action in self.contract.require_human_approval_capabilities
            if not action or (not in_allow and not in_approval):
                return PolicyDecision(
                    decision="DENY",
                    code="ERR_CAPABILITY_DENIED",
                    reason=f"Capability '{action or '<empty>'}' is denied by default contract.",
                    operation_digest=digest,
                    capability=action,
                    usd_amount=str(usd_amount),
                    cumulative_usd=str(self._cumulative_usd),
                    fencing_generation=self.contract.fencing_generation,
                    nonce=nonce,
                )

            # 8. Exact Decimal USD caps
            if usd_amount > self.contract.max_usd_per_action:
                return PolicyDecision(
                    decision="DENY",
                    code="ERR_USD_PER_ACTION_EXCEEDED",
                    reason=(
                        f"Action amount ${usd_amount} exceeds per-action cap "
                        f"${self.contract.max_usd_per_action}."
                    ),
                    operation_digest=digest,
                    capability=action,
                    usd_amount=str(usd_amount),
                    cumulative_usd=str(self._cumulative_usd),
                    fencing_generation=self.contract.fencing_generation,
                    nonce=nonce,
                )

            projected_total = self._cumulative_usd + usd_amount
            if projected_total > self.contract.max_usd_cumulative:
                return PolicyDecision(
                    decision="DENY",
                    code="ERR_USD_CUMULATIVE_EXCEEDED",
                    reason=(
                        f"Projected cumulative exposure ${projected_total} exceeds cap "
                        f"${self.contract.max_usd_cumulative}."
                    ),
                    operation_digest=digest,
                    capability=action,
                    usd_amount=str(usd_amount),
                    cumulative_usd=str(self._cumulative_usd),
                    fencing_generation=self.contract.fencing_generation,
                    nonce=nonce,
                )

            # 9. Human approval gate check (explicit approval capability or irreversible flag)
            if in_approval or bool(operation.get("irreversible", False)):
                if record_usage:
                    self._action_timestamps.append(ts)
                return PolicyDecision(
                    decision="REQUIRE_HUMAN_APPROVAL",
                    code="APPROVAL_REQUIRED",
                    reason=f"Capability '{action}' requires explicit human approval.",
                    operation_digest=digest,
                    capability=action,
                    usd_amount=str(usd_amount),
                    cumulative_usd=str(self._cumulative_usd),
                    fencing_generation=self.contract.fencing_generation,
                    nonce=nonce,
                )

            # 10. ALLOW — record sliding-window timestamp, cumulative USD, and single-use nonce
            if record_usage:
                self._action_timestamps.append(ts)
                self._cumulative_usd = projected_total
                if nonce is not None:
                    self._consumed_nonces.add(nonce)

            return PolicyDecision(
                decision="ALLOW",
                code="ALLOWED",
                reason=f"Capability '{action}' allowed under contract '{self.contract.contract_id}'.",
                operation_digest=digest,
                capability=action,
                usd_amount=str(usd_amount),
                cumulative_usd=str(self._cumulative_usd),
                fencing_generation=self.contract.fencing_generation,
                nonce=nonce,
            )
