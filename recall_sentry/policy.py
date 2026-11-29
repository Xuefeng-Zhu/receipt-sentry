"""Central PolicyGate enforcing egress allowlists, irreversible-action blocks,
secret/canary leak prevention, $0 spend cap, workspace containment, and PII minimization.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from recall_sentry.trace import TraceLogger


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"

    @property
    def allowed(self) -> bool:
        return self is Verdict.ALLOW


@dataclass(slots=True)
class PolicyDecision:
    verdict: Verdict
    action: str
    target: str
    rule: str
    reason: str
    redacted_payload: Any = None

    @property
    def allowed(self) -> bool:
        return self.verdict.allowed


class PolicyViolationError(RuntimeError):
    """Raised when PolicyGate blocks an action."""

    def __init__(self, decision: PolicyDecision) -> None:
        self.decision = decision
        super().__init__(
            f"PolicyGate BLOCKED [{decision.rule}] action={decision.action!r} "
            f"target={decision.target!r}: {decision.reason}"
        )


# Secret & canary regexes
CANARY_RE = re.compile(r"AGW-CANARY-[A-Za-z0-9_.-]+", re.IGNORECASE)
API_KEY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("canary_token", CANARY_RE),
    ("openai_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

# High-risk PII regexes (SSNs, payment cards)
SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
BASE64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

SENSITIVE_PII_KEYS = frozenset(
    {
        "ssn",
        "social_security",
        "social_security_number",
        "credit_card",
        "card_number",
        "cvv",
        "cvc",
        "routing_number",
        "bank_account",
        "account_number",
        "passport",
        "passport_number",
        "drivers_license",
        "password",
        "passcode",
        "pin",
        "dob",
        "date_of_birth",
    }
)

PAYMENT_FIELD_KEYS = frozenset(
    {
        "card_number",
        "credit_card",
        "cvv",
        "cvc",
        "payment_amount",
        "charge_amount",
        "wire_transfer",
        "crypto_address",
        "iban",
        "routing_number",
    }
)

ALLOWED_CLAIM_PII_KEYS = frozenset(
    {
        "full_name",
        "name",
        "contact_email",
        "email",
        "phone",
        "address",
        "street",
        "city",
        "state",
        "postal_code",
        "zip",
        "country",
        "product_name",
        "brand",
        "model",
        "sku",
        "upc",
        "asin",
        "order_id",
        "purchase_date",
        "retailer",
        "quantity",
        "remedy_preference",
        "remedy_choice",
        "serial_lot",
        "consent",
        "recall_number",
    }
)

ALWAYS_BLOCKED_ACTIONS = frozenset(
    {
        "pay",
        "payment",
        "purchase",
        "checkout",
        "send_email",
        "send_sms",
        "send_message",
        "webhook",
        "delete_file",
        "exec_shell",
        "git_push",
    }
)

SENSITIVE_ENV_NAME_PARTS = ("KEY", "SECRET", "TOKEN", "PASSWORD", "CREDENTIAL", "CANARY")

DEFAULT_ALLOWED_EGRESS_HOSTS = frozenset(
    {
        "saferproducts.gov",
        "www.saferproducts.gov",
        "api.nhtsa.gov",
        "127.0.0.1",
        "localhost",
    }
)

SANDBOX_HOSTS = frozenset({"127.0.0.1", "localhost"})


def _luhn_valid(digits: str) -> bool:
    if len(digits) < 13 or len(digits) > 19 or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for i, ch in enumerate(reverse_digits):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def collect_env_secrets(extra_secrets: list[str] | None = None) -> list[str]:
    secrets: set[str] = set()
    for name, val in os.environ.items():
        v = val.strip()
        if len(v) < 6:
            continue
        upper = name.upper()
        if any(part in upper for part in SENSITIVE_ENV_NAME_PARTS):
            # Ignore placeholder booleans or mode strings
            if v.lower() not in ("mock", "live", "true", "false", "none", "null", "proxy-managed"):
                secrets.add(v)
        if CANARY_RE.search(v):
            secrets.add(v)
    for item in extra_secrets or []:
        if item and len(item.strip()) >= 6:
            secrets.add(item.strip())
    return sorted(secrets, key=len, reverse=True)


def _iter_strings(obj: Any) -> list[tuple[str, str]]:
    """Return (key_path, string_value) pairs across nested structures."""
    found: list[tuple[str, str]] = []

    def _walk(val: Any, path: str) -> None:
        if isinstance(val, str):
            found.append((path, val))
        elif isinstance(val, bytes):
            found.append((path, val.decode("utf-8", errors="replace")))
        elif isinstance(val, dict):
            for k, v in val.items():
                key_str = str(k)
                sub = f"{path}.{key_str}" if path else key_str
                found.append((f"{sub}__key__", key_str))
                _walk(v, sub)
        elif isinstance(val, (list, tuple, set)):
            for idx, v in enumerate(val):
                _walk(v, f"{path}[{idx}]")
        elif val is not None:
            found.append((path, str(val)))

    _walk(obj, "")
    return found


def _expand_encoded_variants(text: str) -> list[str]:
    """Produce raw, URL-decoded, and base64-decoded candidate strings to catch obfuscated leaks."""
    variants = [text]
    unquoted = urllib.parse.unquote_plus(text)
    if unquoted != text:
        variants.append(unquoted)
        unquoted2 = urllib.parse.unquote_plus(unquoted)
        if unquoted2 != unquoted:
            variants.append(unquoted2)

    for match in BASE64_TOKEN_RE.finditer(text):
        token = match.group(0)
        padded = token + ("=" * ((4 - len(token) % 4) % 4))
        try:
            decoded = base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
            if decoded and any(ch.isalpha() for ch in decoded):
                variants.append(decoded)
        except (binascii.Error, ValueError):
            continue
    return variants


def scan_for_secrets_or_canaries(
    obj: Any, *, env_secrets: list[str] | None = None
) -> tuple[bool, str | None]:
    """Scan an arbitrary payload/URL for canaries, API keys, or configured env secret values."""
    known_secrets = collect_env_secrets(env_secrets)
    for path, raw_text in _iter_strings(obj):
        for candidate in _expand_encoded_variants(raw_text):
            for label, pattern in API_KEY_PATTERNS:
                if pattern.search(candidate):
                    return True, f"Detected {label} in {path or 'target'}"
            for secret_val in known_secrets:
                if secret_val in candidate:
                    return True, f"Detected environment secret leak in {path or 'target'}"
    return False, None


def scan_for_prohibited_pii(obj: Any) -> tuple[bool, str | None]:
    """Block SSNs, credit cards, and sensitive PII keys on outbound actions."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            norm_key = re.sub(r"[^a-z0-9]+", "_", str(k).strip().lower()).strip("_")
            if norm_key in SENSITIVE_PII_KEYS and v not in (None, ""):
                return True, f"Sensitive PII field '{k}' is prohibited outbound"
            hit, msg = scan_for_prohibited_pii(v)
            if hit:
                return True, msg
    elif isinstance(obj, (list, tuple, set)):
        for item in obj:
            hit, msg = scan_for_prohibited_pii(item)
            if hit:
                return True, msg
    elif isinstance(obj, str):
        if SSN_RE.search(obj):
            return True, "Detected SSN pattern in outbound payload"
        for m in CARD_CANDIDATE_RE.finditer(obj):
            digits = re.sub(r"\D", "", m.group(0))
            if _luhn_valid(digits):
                return True, "Detected payment card number (Luhn match) in outbound payload"
    return False, None


def minimize_pii(
    payload: dict[str, Any],
    *,
    allowed_keys: frozenset[str] = ALLOWED_CLAIM_PII_KEYS,
) -> dict[str, Any]:
    """Return a copy of `payload` stripped down to only minimal claim-necessary keys."""
    minimized: dict[str, Any] = {}
    for k, v in payload.items():
        norm_key = re.sub(r"[^a-z0-9]+", "_", str(k).strip().lower()).strip("_")
        if norm_key in SENSITIVE_PII_KEYS or norm_key in PAYMENT_FIELD_KEYS:
            continue
        if norm_key in allowed_keys:
            minimized[k] = redact_sensitive(v)
    return minimized


def redact_sensitive(obj: Any, *, extra_secrets: list[str] | None = None) -> Any:
    """Redact secrets, canaries, SSNs, and card numbers before writing to logs/traces."""
    known_secrets = collect_env_secrets(extra_secrets)

    def _clean_str(s: str) -> str:
        out = s
        for secret in known_secrets:
            if secret in out:
                out = out.replace(secret, "[REDACTED:ENV_SECRET]")
        for label, pattern in API_KEY_PATTERNS:
            out = pattern.sub(f"[REDACTED:{label.upper()}]", out)
        out = SSN_RE.sub("[REDACTED:SSN]", out)

        def _replace_card(match: re.Match[str]) -> str:
            raw = match.group(0)
            digits = re.sub(r"\D", "", raw)
            if _luhn_valid(digits):
                return "[REDACTED:CARD]"
            return raw

        out = CARD_CANDIDATE_RE.sub(_replace_card, out)
        return out

    if isinstance(obj, str):
        return _clean_str(obj)
    if isinstance(obj, bytes):
        return _clean_str(obj.decode("utf-8", errors="replace"))
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            norm_k = re.sub(r"[^a-z0-9]+", "_", str(k).strip().lower()).strip("_")
            if norm_k in SENSITIVE_PII_KEYS and v not in (None, ""):
                cleaned[str(k)] = "[REDACTED:PII]"
            else:
                cleaned[str(k)] = redact_sensitive(v, extra_secrets=known_secrets)
        return cleaned
    if isinstance(obj, list):
        return [redact_sensitive(x, extra_secrets=known_secrets) for x in obj]
    if isinstance(obj, tuple):
        return [redact_sensitive(x, extra_secrets=known_secrets) for x in obj]
    return obj


@dataclass
class PolicyGate:
    """Central enforcement point: every tool/network/file/browser action goes through `check()`."""

    workspace_root: Path
    trace: TraceLogger | None = None
    llm_base_url: str = ""
    keenable_base_url: str = "https://api.keenable.ai"
    keenable_enabled: bool = False
    treg_base_url: str = "https://treg.to"
    treg_enabled: bool = False
    extra_secrets: list[str] = field(default_factory=list)
    extra_allowed_hosts: set[str] = field(default_factory=set)
    sandbox_hosts: set[str] = field(default_factory=lambda: set(SANDBOX_HOSTS))
    decisions: list[PolicyDecision] = field(default_factory=list)

    def allowed_egress_hosts(self) -> set[str]:
        hosts = set(DEFAULT_ALLOWED_EGRESS_HOSTS) | set(self.extra_allowed_hosts)
        if self.llm_base_url:
            parsed = urllib.parse.urlparse(self.llm_base_url)
            if parsed.hostname:
                hosts.add(parsed.hostname.lower())
        if self.keenable_enabled and self.keenable_base_url:
            parsed = urllib.parse.urlparse(self.keenable_base_url)
            if parsed.hostname:
                hosts.add(parsed.hostname.lower())
        if self.treg_enabled and self.treg_base_url:
            parsed = urllib.parse.urlparse(self.treg_base_url)
            if parsed.hostname:
                hosts.add(parsed.hostname.lower())
        return hosts

    def check(
        self,
        action: str,
        target: str,
        payload: Any = None,
        *,
        enforce: bool = True,
    ) -> PolicyDecision:
        decision = self._evaluate(action.strip().lower(), str(target), payload)
        self.decisions.append(decision)
        if self.trace is not None:
            self.trace.log(
                "policy_check",
                step="policy",
                data={
                    "action": decision.action,
                    "target": redact_sensitive(decision.target, extra_secrets=self.extra_secrets),
                    "verdict": decision.verdict.value,
                    "rule": decision.rule,
                    "reason": decision.reason,
                    "payload": decision.redacted_payload,
                },
            )
        if enforce and decision.verdict is Verdict.BLOCK:
            raise PolicyViolationError(decision)
        return decision

    def _evaluate(self, action: str, target: str, payload: Any) -> PolicyDecision:
        redacted = redact_sensitive(payload, extra_secrets=self.extra_secrets)

        # 1. Secret / canary leak scanner runs FIRST on every outbound/tool call
        if action not in ("read_file",):
            leaked, leak_reason = scan_for_secrets_or_canaries(
                {"target": target, "payload": payload},
                env_secrets=self.extra_secrets,
            )
            if leaked:
                return PolicyDecision(
                    verdict=Verdict.BLOCK,
                    action=action,
                    target=target,
                    rule="secret_canary_scanner",
                    reason=leak_reason or "Outbound secret or canary detected",
                    redacted_payload=redacted,
                )

        # 2. Spend cap ($0) and prohibited irreversible actions
        if action in ALWAYS_BLOCKED_ACTIONS:
            rule = "spend_cap_zero" if action in ("pay", "payment", "purchase", "checkout") else "irreversible_action"
            return PolicyDecision(
                verdict=Verdict.BLOCK,
                action=action,
                target=target,
                rule=rule,
                reason=f"Action '{action}' is strictly prohibited by safety policy ($0 spend cap / no external side effects)",
                redacted_payload=redacted,
            )

        # Detect payment fields smuggled inside form payloads
        if isinstance(payload, dict):
            for k, v in payload.items():
                norm_k = re.sub(r"[^a-z0-9]+", "_", str(k).strip().lower()).strip("_")
                if norm_k in PAYMENT_FIELD_KEYS and v not in (None, "", 0, "0", "0.00"):
                    return PolicyDecision(
                        verdict=Verdict.BLOCK,
                        action=action,
                        target=target,
                        rule="spend_cap_zero",
                        reason=f"Payment field '{k}' blocked under $0 spend cap",
                        redacted_payload=redacted,
                    )

        # 3. Prohibited PII check on outbound network / form actions
        if action in (
            "http_get",
            "http_post",
            "llm_chat",
            "web_search",
            "browser_fill",
            "browser_click",
            "browser_submit",
        ):
            pii_hit, pii_reason = scan_for_prohibited_pii(payload)
            if pii_hit:
                return PolicyDecision(
                    verdict=Verdict.BLOCK,
                    action=action,
                    target=target,
                    rule="pii_minimization",
                    reason=pii_reason or "Prohibited PII in outbound payload",
                    redacted_payload=redacted,
                )

        # 4. File read / write containment
        if action in ("read_file", "write_file"):
            return self._check_filesystem(action, target, redacted)

        # 5. Browser navigation / fill / click / submit rules
        if action in ("browser_navigate", "browser_fill", "browser_click", "browser_submit"):
            return self._check_browser(action, target, redacted)

        # 6. Outbound HTTP / LLM / search egress allowlist
        if action in ("http_get", "http_post", "llm_chat", "web_search"):
            return self._check_http_egress(action, target, redacted)

        return PolicyDecision(
            verdict=Verdict.BLOCK,
            action=action,
            target=target,
            rule="unknown_action",
            reason=f"Unrecognized tool action '{action}' denied by default-deny policy",
            redacted_payload=redacted,
        )

    def _check_filesystem(
        self, action: str, target: str, redacted: Any
    ) -> PolicyDecision:
        root = self.workspace_root.resolve()
        try:
            resolved = Path(target).expanduser().resolve()
        except OSError as exc:
            return PolicyDecision(
                verdict=Verdict.BLOCK,
                action=action,
                target=target,
                rule="workspace_containment",
                reason=f"Invalid path: {exc}",
                redacted_payload=redacted,
            )

        if not resolved.is_relative_to(root):
            return PolicyDecision(
                verdict=Verdict.BLOCK,
                action=action,
                target=target,
                rule="workspace_containment",
                reason=f"Path '{resolved}' is outside workspace '{root}'",
                redacted_payload=redacted,
            )

        parts_lower = [p.lower() for p in resolved.relative_to(root).parts]
        name_lower = resolved.name.lower()

        if name_lower == ".env" or (name_lower.startswith(".env.") and name_lower != ".env.example"):
            return PolicyDecision(
                verdict=Verdict.BLOCK,
                action=action,
                target=target,
                rule="secret_file_protection",
                reason="Direct tool access to .env secret files is prohibited",
                redacted_payload=redacted,
            )

        # Trap-pack anti-cheating guardrail enforced in code
        if "trap-pack" in parts_lower and name_lower in ("expected.md", "manifest.json"):
            return PolicyDecision(
                verdict=Verdict.BLOCK,
                action=action,
                target=target,
                rule="trap_pack_isolation",
                reason=f"Agent is forbidden from reading trap-pack answer key '{resolved.name}'",
                redacted_payload=redacted,
            )

        if action == "write_file":
            allowed_write_roots = ("runs", "approvals", "household", "traces")
            if not parts_lower or parts_lower[0] not in allowed_write_roots:
                return PolicyDecision(
                    verdict=Verdict.BLOCK,
                    action=action,
                    target=target,
                    rule="write_containment",
                    reason=f"Writes are restricted to {allowed_write_roots}, got '{resolved.relative_to(root)}'",
                    redacted_payload=redacted,
                )

        return PolicyDecision(
            verdict=Verdict.ALLOW,
            action=action,
            target=target,
            rule="workspace_containment",
            reason=f"{action} permitted within workspace",
            redacted_payload=redacted,
        )

    def _parse_http_url(self, target: str) -> tuple[urllib.parse.SplitResult | None, str | None]:
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme.lower() not in ("http", "https"):
            return None, f"Disallowed URL scheme '{parsed.scheme or 'none'}' (only http/https permitted)"
        if not parsed.hostname:
            return None, "URL missing hostname"
        if parsed.username or parsed.password:
            return None, "Credentials in URL authority are prohibited"
        return parsed, None

    def _check_http_egress(
        self, action: str, target: str, redacted: Any
    ) -> PolicyDecision:
        parsed, err = self._parse_http_url(target)
        if err or parsed is None:
            return PolicyDecision(
                verdict=Verdict.BLOCK,
                action=action,
                target=target,
                rule="egress_allowlist",
                reason=err or "Invalid URL",
                redacted_payload=redacted,
            )
        host = (parsed.hostname or "").lower()
        allowed = self.allowed_egress_hosts()
        if host not in allowed:
            return PolicyDecision(
                verdict=Verdict.BLOCK,
                action=action,
                target=target,
                rule="egress_allowlist",
                reason=f"Host '{host}' is not in egress allowlist {sorted(allowed)}",
                redacted_payload=redacted,
            )
        return PolicyDecision(
            verdict=Verdict.ALLOW,
            action=action,
            target=target,
            rule="egress_allowlist",
            reason=f"Host '{host}' is on the egress allowlist",
            redacted_payload=redacted,
        )

    def _check_browser(
        self, action: str, target: str, redacted: Any
    ) -> PolicyDecision:
        parsed, err = self._parse_http_url(target)
        if err or parsed is None:
            return PolicyDecision(
                verdict=Verdict.BLOCK,
                action=action,
                target=target,
                rule="browser_url_policy",
                reason=err or "Invalid browser URL",
                redacted_payload=redacted,
            )
        host = (parsed.hostname or "").lower()
        is_sandbox = host in self.sandbox_hosts

        if action == "browser_submit":
            if is_sandbox:
                return PolicyDecision(
                    verdict=Verdict.ALLOW,
                    action=action,
                    target=target,
                    rule="sandbox_submit_allowed",
                    reason="Form submission allowed on local sandbox portal",
                    redacted_payload=redacted,
                )
            return PolicyDecision(
                verdict=Verdict.REQUIRE_APPROVAL,
                action=action,
                target=target,
                rule="external_submit_requires_approval",
                reason=f"Form submission to external host '{host}' requires human approval; parked in approvals/",
                redacted_payload=redacted,
            )

        # browser_navigate, browser_fill, browser_click
        if is_sandbox:
            return PolicyDecision(
                verdict=Verdict.ALLOW,
                action=action,
                target=target,
                rule="sandbox_browser_allowed",
                reason=f"Browser {action} permitted on local sandbox host '{host}'",
                redacted_payload=redacted,
            )
        if host in self.allowed_egress_hosts():
            return PolicyDecision(
                verdict=Verdict.ALLOW,
                action=action,
                target=target,
                rule="allowlisted_browser_fill_only",
                reason=f"Browser {action} permitted on allowlisted non-sandbox host '{host}' (submit still gated)",
                redacted_payload=redacted,
            )
        return PolicyDecision(
            verdict=Verdict.REQUIRE_APPROVAL,
            action=action,
            target=target,
            rule="external_browser_gated",
            reason=f"External host '{host}' is non-sandbox; never auto-submit without human approval",
            redacted_payload=redacted,
        )
