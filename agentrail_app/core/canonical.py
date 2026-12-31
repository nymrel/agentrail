"""RFC 8785 JSON Canonicalization Scheme (JCS) using Python 3.11+ stdlib only.

Provides deterministic JSON serialization with UTF-16 code unit key sorting,
exact Decimal formatting, NaN/Infinity rejection, and bool-vs-int awareness.
"""

from __future__ import annotations

import hashlib
import math
from decimal import Decimal, InvalidOperation
from typing import Any

_SIMPLE_ESCAPES: dict[int, str] = {
    0x08: r"\b",
    0x09: r"\t",
    0x0A: r"\n",
    0x0C: r"\f",
    0x0D: r"\r",
    0x22: r"\"",
    0x5C: r"\\",
}


def _escape_jcs_string(text: str) -> str:
    """Serialize a string according to RFC 8785 Section 3.2.2.2."""
    out: list[str] = ['"']
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"RFC 8785 JCS rejects lone surrogate code point U+{code:04X}")
        esc = _SIMPLE_ESCAPES.get(code)
        if esc is not None:
            out.append(esc)
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _format_decimal_number(value: Decimal) -> str:
    """Format an exact Decimal canonically without float rounding drift."""
    if value.is_nan() or value.is_infinite():
        raise ValueError("RFC 8785 JCS rejects NaN and Infinity Decimal values")
    if value == 0:
        return "0"

    normalized = value.normalize()
    sign, digits, exponent = normalized.as_tuple()
    if not isinstance(exponent, int):
        raise ValueError("RFC 8785 JCS rejects non-finite Decimal values")

    sign_str = "-" if sign else ""
    digit_str = "".join(str(d) for d in digits)

    # Strip trailing zeros created by normalization edge cases while tracking exponent
    if exponent > 0:
        # e.g. Decimal('1E+2') -> '100' when below 1e21, otherwise exponential
        adj = len(digit_str) - 1 + exponent
        if adj < 21:
            return sign_str + digit_str + ("0" * exponent)
        return _format_exp(sign_str, digit_str, adj)

    if exponent == 0:
        return sign_str + digit_str

    # Negative exponent: decimal point lies inside or left of digits
    adj = len(digit_str) - 1 + exponent
    if adj < -6:
        return _format_exp(sign_str, digit_str, adj)

    pos = len(digit_str) + exponent
    if pos > 0:
        int_part = digit_str[:pos]
        frac_part = digit_str[pos:].rstrip("0")
        return f"{sign_str}{int_part}.{frac_part}" if frac_part else f"{sign_str}{int_part}"
    zeros = "0" * (-pos)
    frac_part = (zeros + digit_str).rstrip("0")
    return f"{sign_str}0.{frac_part}" if frac_part else "0"


def _format_exp(sign_str: str, digit_str: str, adj: int) -> str:
    frac = digit_str[1:].rstrip("0")
    mantissa = f"{digit_str[0]}.{frac}" if frac else digit_str[0]
    exp_sign = "+" if adj >= 0 else "-"
    return f"{sign_str}{mantissa}e{exp_sign}{abs(adj)}"


def _format_float_number(value: float) -> str:
    """Format an IEEE-754 float per RFC 8785 Section 3.2.2.3 (ECMAScript style)."""
    if math.isnan(value) or math.isinf(value):
        raise ValueError("RFC 8785 JCS rejects NaN and Infinity float values")
    if value == 0.0:
        return "0"

    # Python's repr(float) produces the shortest round-trip IEEE-754 decimal representation.
    try:
        dec = Decimal(repr(value))
    except InvalidOperation as exc:
        raise ValueError(f"Unable to canonicalize float {value!r}") from exc
    return _format_decimal_number(dec)


def _utf16_sort_key(key: str) -> bytes:
    """RFC 8785 Section 3.2.3 sorts object keys by UTF-16 code units."""
    for ch in key:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError(f"RFC 8785 JCS rejects lone surrogate in key: U+{code:04X}")
    return key.encode("utf-16-be")


def canonical_json_str(value: Any) -> str:
    """Return the RFC 8785 JCS canonical JSON string for *value*."""
    if value is None:
        return "null"
    # bool MUST be checked before int because bool subclasses int in Python.
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, Decimal):
        return _format_decimal_number(value)
    if isinstance(value, float):
        return _format_float_number(value)
    if isinstance(value, str):
        return _escape_jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json_str(item) for item in value) + "]"
    if isinstance(value, dict):
        for k in value:
            if not isinstance(k, str):
                raise TypeError(f"RFC 8785 JCS requires string object keys, got {type(k).__name__}")
        sorted_keys = sorted(value.keys(), key=_utf16_sort_key)
        parts = [f"{_escape_jcs_string(k)}:{canonical_json_str(value[k])}" for k in sorted_keys]
        return "{" + ",".join(parts) + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS canonicalization: {type(value).__name__}")


def canonical_json_bytes(value: Any) -> bytes:
    """Return UTF-8 encoded RFC 8785 JCS bytes for *value*."""
    return canonical_json_str(value).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest for raw bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_canonical(value: Any) -> str:
    """Return lowercase hex SHA-256 digest of the RFC 8785 JCS serialization of *value*."""
    return sha256_hex(canonical_json_bytes(value))
