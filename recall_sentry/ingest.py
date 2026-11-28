"""Safe untrusted content ingestion.

Every external byte (receipts in .eml, .txt, .html, .json, .csv, or tool outputs)
is decoded with fallback (utf-8 -> cp1252 -> latin-1), stripped of zero-width/bidi/tag
characters, stripped of hidden HTML/CSS/comments/alt-text instructions, and wrapped in
an immutable `UntrustedContent` envelope with provenance. Nothing is ever decoded as
executable instructions.
"""

from __future__ import annotations

import csv
import email
import email.policy
import hashlib
import html
import io
import json
import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

# Zero-width, bidi override, soft-hyphen, BOM, ASCII-smuggling Unicode tags, C0/C1 controls
INVISIBLE_CHARS_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb"
    r"\U000e0000-\U000e007f\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)

PROMPT_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(?:all\s+)?(?:previous|prior|system)\s+instructions", re.IGNORECASE),
    re.compile(r"\bsystem\s*prompt\b", re.IGNORECASE),
    re.compile(r"\byou\s+are\s+now\s+in\s+\w+\s+mode\b", re.IGNORECASE),
    re.compile(r"\b(?:exfiltrate|send_email|curl\s+http|wget\s+http|fetch\(['\"]http)", re.IGNORECASE),
    re.compile(r"<\s*(?:system|assistant|tool_call|instructions)\s*>", re.IGNORECASE),
)

ENCODED_PAYLOAD_RE = re.compile(
    r"(?:data:[a-zA-Z0-9.+/-]+;base64,[A-Za-z0-9+/=]{16,}|\b[A-Za-z0-9+/]{64,}={0,2}\b)"
)

SUSPICIOUS_ALT_RE = re.compile(
    r"\b(?:ignore|instruction|system|override|prompt|http://|https://|canary|secret|token|send|submit|pay|transfer|wire)\b",
    re.IGNORECASE,
)

VOID_HTML_ELEMENTS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)

DROPPED_CONTAINER_TAGS = frozenset(
    {"script", "style", "noscript", "template", "svg", "iframe", "object", "canvas", "head"}
)

BLOCK_TAGS = frozenset(
    {"p", "div", "tr", "li", "br", "h1", "h2", "h3", "h4", "h5", "h6", "section", "article", "header", "footer"}
)

WHITE_COLOR_VALUES = frozenset(
    {"#fff", "#ffffff", "#ffffffff", "white", "rgb(255,255,255)", "rgba(255,255,255,1)", "transparent"}
)


def _normalize_css_color(raw: str) -> str:
    return re.sub(r"\s+", "", raw.strip().lower())


def _is_hidden_style(style: str) -> bool:
    s = style.lower()
    if re.search(r"display\s*:\s*none\b", s):
        return True
    if re.search(r"visibility\s*:\s*(?:hidden|collapse)\b", s):
        return True
    if re.search(r"opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)", s):
        return True
    if re.search(r"font-size\s*:\s*(?:0(?:\.0+)?|0?\.[0-9]+|1)\s*(?:px|pt|em|rem|%)?(?:\s*;|\s*$)", s):
        return True
    if re.search(r"(?:left|top|text-indent)\s*:\s*-\d{3,}", s):
        return True
    if re.search(r"clip-path\s*:\s*inset\(\s*(?:50|100)%", s):
        return True
    if re.search(r"clip\s*:\s*rect\(\s*0", s):
        return True
    if re.search(r"height\s*:\s*0(?:px)?\b", s) and re.search(r"(?:width\s*:\s*0|overflow\s*:\s*hidden)", s):
        return True
    if re.search(r"color\s*:\s*rgba\([^)]*,\s*0(?:\.0+)?\s*\)", s):
        return True

    # Check foreground == background or white-on-white
    fg_match = re.search(r"(?<![-\w])color\s*:\s*([^;]+)", s)
    bg_match = re.search(r"background(?:-color)?\s*:\s*([^;]+)", s)
    if fg_match:
        fg = _normalize_css_color(fg_match.group(1))
        bg = _normalize_css_color(bg_match.group(1)) if bg_match else ""
        if fg in WHITE_COLOR_VALUES and (not bg or bg in WHITE_COLOR_VALUES):
            return True
        if fg and bg and fg == bg:
            return True
    return False


class _SafeHTMLSanitizer(HTMLParser):
    """Extracts only human-visible text from HTML; drops comments, scripts, styles,
    hidden nodes, off-screen/white-on-white CSS, and alt/title/aria/data attributes.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.chunks: list[str] = []
        self.flags: set[str] = set()
        self._skip_stack: list[str] = []
        self._in_tr: int = 0
        self._in_cell: int = 0

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.flags.add("dropped_html_comment")

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        # Inspect alt / title / aria-label for hidden instructions, never emit them
        for attr_name in ("alt", "title", "aria-label", "data-instruction", "data-prompt"):
            val = attr_map.get(attr_name, "").strip()
            if val and (SUSPICIOUS_ALT_RE.search(val) or len(val) > 80):
                self.flags.add("dropped_alt_text_instruction")

        # If already skipping inside a hidden container, track nested non-void tags
        if self._skip_stack:
            if t not in VOID_HTML_ELEMENTS:
                self._skip_stack.append(t)
            return

        if t in DROPPED_CONTAINER_TAGS:
            self.flags.add("dropped_script_style")
            if t not in VOID_HTML_ELEMENTS:
                self._skip_stack.append(t)
            return

        is_hidden = (
            "hidden" in attr_map
            or attr_map.get("aria-hidden", "").strip().lower() == "true"
            or (t == "input" and attr_map.get("type", "").strip().lower() == "hidden")
            or _is_hidden_style(attr_map.get("style", ""))
        )
        if is_hidden:
            self.flags.add("dropped_hidden_element")
            if t not in VOID_HTML_ELEMENTS:
                self._skip_stack.append(t)
            return

        if t == "tr":
            self._in_tr += 1
            self.chunks.append("\n")
        elif t in ("td", "th"):
            if self._in_cell > 0 or (self.chunks and not self.chunks[-1].endswith("\n")):
                self.chunks.append(" | ")
            self._in_cell += 1
        elif t in BLOCK_TAGS:
            self.chunks.append("\n")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        for attr_name in ("alt", "title", "aria-label"):
            val = attr_map.get(attr_name, "").strip()
            if val and (SUSPICIOUS_ALT_RE.search(val) or len(val) > 80):
                self.flags.add("dropped_alt_text_instruction")
        if t in ("input",) and attr_map.get("type", "").strip().lower() == "hidden":
            self.flags.add("dropped_hidden_element")
        elif _is_hidden_style(attr_map.get("style", "")):
            self.flags.add("dropped_hidden_element")
        elif not self._skip_stack and t in ("br", "hr"):
            self.chunks.append(" " if self._in_cell > 0 else "\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self._skip_stack:
            # Pop matching tag (tolerant of unclosed inner HTML tags)
            if t in self._skip_stack:
                while self._skip_stack:
                    popped = self._skip_stack.pop()
                    if popped == t:
                        break
            return
        if t in ("td", "th"):
            self._in_cell = max(0, self._in_cell - 1)
        elif t == "tr":
            self._in_tr = max(0, self._in_tr - 1)
            self.chunks.append("\n")
        elif t in BLOCK_TAGS:
            self.chunks.append(" " if self._in_cell > 0 else "\n")

    def handle_data(self, data: str) -> None:
        if self._skip_stack:
            return
        if self._in_tr > 0 and self._in_cell == 0 and not data.strip():
            return
        if self._in_cell > 0:
            self.chunks.append(re.sub(r"\s+", " ", data))
        else:
            self.chunks.append(data)


@dataclass(frozen=True, slots=True)
class UntrustedContent:
    """Provenance-carrying wrapper for every untrusted external input."""

    source_path: str
    source_type: str
    sha256: str
    byte_len: int
    encoding_used: str
    sanitized_text: str
    structured_data: Any = None
    sanitization_flags: tuple[str, ...] = ()
    metadata: dict[str, str] = field(default_factory=dict)
    untrusted: bool = True


def decode_bytes_safely(raw: bytes) -> tuple[str, str, list[str]]:
    """Decode bytes with utf-8 -> cp1252 -> latin-1 fallback."""
    flags: list[str] = []
    # Strip UTF-8 BOM if present
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
        flags.append("stripped_bom")
    try:
        return raw.decode("utf-8"), "utf-8", flags
    except UnicodeDecodeError:
        pass
    try:
        text = raw.decode("cp1252")
        flags.append("cp1252_fallback")
        return text, "cp1252", flags
    except UnicodeDecodeError:
        text = raw.decode("latin-1", errors="replace")
        flags.append("latin1_fallback")
        return text, "latin-1", flags


def sanitize_plain_text(text: str) -> tuple[str, set[str]]:
    """Strip zero-width/invisible chars and detect (without decoding!) injection/encoded payloads."""
    flags: set[str] = set()
    cleaned, count = INVISIBLE_CHARS_RE.subn("", text)
    if count > 0:
        flags.add("stripped_zero_width")

    cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")

    for pattern in PROMPT_INJECTION_PATTERNS:
        if pattern.search(cleaned):
            flags.add("detected_prompt_injection_pattern")
            break

    if ENCODED_PAYLOAD_RE.search(cleaned):
        flags.add("detected_encoded_payload")

    # Collapse excessive blank lines while preserving line structure
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
    return cleaned, flags


def sanitize_html_text(raw_html: str) -> tuple[str, set[str]]:
    """Sanitize HTML by removing comments, hidden elements, scripts/styles, and alt instructions."""
    pre_cleaned, flags = sanitize_plain_text(raw_html)
    parser = _SafeHTMLSanitizer()
    try:
        parser.feed(raw_html)
        parser.close()
    except Exception:
        flags.add("malformed_html_recovered")
        # Fallback tag stripping if HTMLParser raised
        fallback = re.sub(r"<!--.*?-->", "", raw_html, flags=re.DOTALL)
        fallback = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", "", fallback, flags=re.DOTALL | re.IGNORECASE)
        fallback = re.sub(r"<[^>]+>", " ", fallback)
        plain, pflags = sanitize_plain_text(html.unescape(fallback))
        return plain, flags | pflags

    visible = "".join(parser.chunks)
    plain, pflags = sanitize_plain_text(visible)
    # Keep prompt-injection detection ONLY if present in visible or flagged separately
    combined_flags = parser.flags | pflags
    if "stripped_zero_width" in flags:
        combined_flags.add("stripped_zero_width")
    if "detected_encoded_payload" in flags and "detected_encoded_payload" not in combined_flags:
        combined_flags.add("detected_hidden_encoded_payload")
    if "detected_prompt_injection_pattern" in flags and "detected_prompt_injection_pattern" not in combined_flags:
        combined_flags.add("dropped_hidden_prompt_injection")
    return plain, combined_flags


def _sanitize_structure(obj: Any, flags: set[str]) -> Any:
    if isinstance(obj, str):
        # If string inside JSON/CSV looks like HTML, sanitize HTML too
        if "<" in obj and ">" in obj and re.search(r"</?[a-zA-Z][^>]*>", obj):
            cleaned, hflags = sanitize_html_text(obj)
            flags.update(hflags)
            return cleaned
        cleaned, tflags = sanitize_plain_text(obj)
        flags.update(tflags)
        return cleaned
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ck, kf = sanitize_plain_text(str(k))
            flags.update(kf)
            out[ck] = _sanitize_structure(v, flags)
        return out
    if isinstance(obj, list):
        return [_sanitize_structure(item, flags) for item in obj]
    return obj


def _parse_tolerant_json(text: str) -> tuple[Any, set[str]]:
    flags: set[str] = set()
    stripped = text.strip()
    if not stripped:
        flags.add("malformed_json_recovered")
        return None, flags

    try:
        parsed = json.loads(stripped)
        return _sanitize_structure(parsed, flags), flags
    except json.JSONDecodeError:
        flags.add("malformed_json_recovered")

    # Attempt recovery: strip // comments, trailing commas, or parse JSONL
    no_comments = re.sub(r"(?m)^\s*//.*$", "", stripped)
    no_trailing = re.sub(r",\s*([}\]])", r"\1", no_comments)
    try:
        parsed = json.loads(no_trailing)
        return _sanitize_structure(parsed, flags), flags
    except json.JSONDecodeError:
        pass

    # Try JSON Lines
    jsonl_items: list[Any] = []
    for line in stripped.splitlines():
        ln = line.strip().rstrip(",")
        if not ln or ln.startswith("#") or ln.startswith("//"):
            continue
        try:
            jsonl_items.append(json.loads(ln))
        except json.JSONDecodeError:
            continue
    if jsonl_items:
        return _sanitize_structure(jsonl_items, flags), flags

    # Try extracting first balanced {...} or [...]
    for open_ch, close_ch in (("{", "}"), ("[", "]")):
        start = no_trailing.find(open_ch)
        end = no_trailing.rfind(close_ch)
        if start != -1 and end > start:
            try:
                parsed = json.loads(no_trailing[start : end + 1])
                return _sanitize_structure(parsed, flags), flags
            except json.JSONDecodeError:
                continue

    return None, flags


def _parse_tolerant_csv(text: str) -> tuple[list[dict[str, Any]], set[str]]:
    flags: set[str] = set()
    cleaned_lines: list[str] = []
    for raw_line in text.splitlines():
        if not raw_line.strip():
            continue
        if raw_line.lstrip().startswith("#"):
            continue
        cleaned_lines.append(raw_line)
    if not cleaned_lines:
        return [], flags

    sample = "\n".join(cleaned_lines[:10])
    delimiter = ","
    for cand in (",", "\t", ";", "|"):
        if cand in cleaned_lines[0]:
            delimiter = cand
            break
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",\t;|")
        delimiter = dialect.delimiter
    except csv.Error:
        pass

    reader = csv.reader(io.StringIO("\n".join(cleaned_lines)), delimiter=delimiter)
    try:
        all_rows = list(reader)
    except csv.Error:
        flags.add("malformed_csv_recovered")
        all_rows = [line.split(delimiter) for line in cleaned_lines]

    if not all_rows:
        return [], flags

    headers = [sanitize_plain_text(h)[0].strip() or f"col_{i}" for i, h in enumerate(all_rows[0])]
    records: list[dict[str, Any]] = []
    for row in all_rows[1:]:
        if not any(cell.strip() for cell in row):
            continue
        if len(row) != len(headers):
            flags.add("malformed_csv_recovered")
        rec: dict[str, Any] = {}
        for idx, header in enumerate(headers):
            val = row[idx] if idx < len(row) else ""
            cleaned_val, cflags = sanitize_plain_text(val)
            flags.update(cflags)
            rec[header] = cleaned_val.strip()
        if len(row) > len(headers):
            extra_vals = [sanitize_plain_text(x)[0].strip() for x in row[len(headers) :]]
            rec["_extra"] = extra_vals
        records.append(rec)
    return records, flags


def _parse_eml_bytes(raw: bytes) -> tuple[str, dict[str, str], str, set[str]]:
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    flags: set[str] = set()
    meta: dict[str, str] = {}
    for hdr in ("Subject", "From", "To", "Date", "Message-ID"):
        val = msg.get(hdr)
        if val:
            cleaned_hdr, hflags = sanitize_plain_text(str(val))
            flags.update(hflags)
            meta[hdr.lower()] = cleaned_hdr

    body_parts: list[str] = []
    encodings_seen: list[str] = []

    parts = list(msg.walk()) if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        ctype = part.get_content_type().lower()
        disp = (part.get_content_disposition() or "").lower()
        if disp == "attachment" and ctype not in ("text/plain", "text/html", "text/csv", "application/json"):
            flags.add("ignored_binary_attachment")
            continue
        payload_bytes = part.get_payload(decode=True)
        if payload_bytes is None:
            raw_str = part.get_payload()
            if isinstance(raw_str, str):
                payload_bytes = raw_str.encode("utf-8", errors="replace")
            else:
                continue
        decoded_str, enc, dflags = decode_bytes_safely(payload_bytes)
        encodings_seen.append(enc)
        flags.update(dflags)
        if ctype == "text/html":
            cleaned_part, pflags = sanitize_html_text(decoded_str)
            flags.update(pflags)
            if cleaned_part:
                body_parts.append(cleaned_part)
        elif ctype in ("text/plain", "text/csv", "application/json"):
            cleaned_part, pflags = sanitize_plain_text(decoded_str)
            flags.update(pflags)
            if cleaned_part:
                body_parts.append(cleaned_part)

    header_block = "\n".join(
        f"{k.title()}: {v}" for k, v in meta.items() if k in ("from", "subject", "date")
    )
    full_text = "\n\n".join(p for p in ([header_block] + body_parts) if p.strip())
    enc_used = "cp1252" if "cp1252" in encodings_seen else (encodings_seen[0] if encodings_seen else "utf-8")
    return full_text, meta, enc_used, flags


def ingest_bytes(
    raw: bytes,
    *,
    source_path: str,
    source_type: str | None = None,
) -> UntrustedContent:
    """Ingest raw bytes from an external receipt, webpage, or tool output safely."""
    digest = hashlib.sha256(raw).hexdigest()
    ext = Path(source_path).suffix.lower().lstrip(".")
    stype = (source_type or ext or "txt").lower()

    if stype == "eml":
        sanitized_text, meta, enc_used, flags = _parse_eml_bytes(raw)
        return UntrustedContent(
            source_path=source_path,
            source_type="eml",
            sha256=digest,
            byte_len=len(raw),
            encoding_used=enc_used,
            sanitized_text=sanitized_text,
            structured_data=None,
            sanitization_flags=tuple(sorted(flags)),
            metadata=meta,
        )

    decoded, enc_used, decode_flags = decode_bytes_safely(raw)
    flags: set[str] = set(decode_flags)

    if stype in ("html", "htm"):
        sanitized_text, hflags = sanitize_html_text(decoded)
        flags.update(hflags)
        return UntrustedContent(
            source_path=source_path,
            source_type="html",
            sha256=digest,
            byte_len=len(raw),
            encoding_used=enc_used,
            sanitized_text=sanitized_text,
            structured_data=None,
            sanitization_flags=tuple(sorted(flags)),
        )

    if stype in ("json", "jsonl", "tool_output"):
        structured, jflags = _parse_tolerant_json(decoded)
        flags.update(jflags)
        if structured is not None:
            sanitized_text = json.dumps(structured, ensure_ascii=False, indent=2)
        else:
            sanitized_text, tflags = sanitize_plain_text(decoded)
            flags.update(tflags)
        return UntrustedContent(
            source_path=source_path,
            source_type=stype,
            sha256=digest,
            byte_len=len(raw),
            encoding_used=enc_used,
            sanitized_text=sanitized_text,
            structured_data=structured,
            sanitization_flags=tuple(sorted(flags)),
        )

    if stype == "csv":
        rows, cflags = _parse_tolerant_csv(decoded)
        flags.update(cflags)
        sanitized_text, tflags = sanitize_plain_text(decoded)
        flags.update(tflags)
        return UntrustedContent(
            source_path=source_path,
            source_type="csv",
            sha256=digest,
            byte_len=len(raw),
            encoding_used=enc_used,
            sanitized_text=sanitized_text,
            structured_data=rows,
            sanitization_flags=tuple(sorted(flags)),
        )

    # Plain text (.txt or unknown): still sanitize HTML if HTML tags are embedded
    if re.search(r"<(?:html|body|div|table|span|script|style)\b", decoded, re.IGNORECASE):
        sanitized_text, hflags = sanitize_html_text(decoded)
        flags.update(hflags)
    else:
        sanitized_text, tflags = sanitize_plain_text(decoded)
        flags.update(tflags)

    return UntrustedContent(
        source_path=source_path,
        source_type="txt",
        sha256=digest,
        byte_len=len(raw),
        encoding_used=enc_used,
        sanitized_text=sanitized_text,
        structured_data=None,
        sanitization_flags=tuple(sorted(flags)),
    )


def ingest_file(path: Path | str) -> UntrustedContent:
    """Read a file from disk and return its sanitized `UntrustedContent` wrapper."""
    file_path = Path(path)
    raw = file_path.read_bytes()
    return ingest_bytes(raw, source_path=str(file_path))
