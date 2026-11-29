"""Receipt Sentry — household receipt & product safety recall agent."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

__version__ = "0.1.0"

PACKAGE_ROOT = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_ROOT.parent


def load_dotenv(dotenv_path: Path | None = None, *, override: bool = False) -> dict[str, str]:
    """Minimal stdlib .env loader (never executes values)."""
    path = dotenv_path or (REPO_ROOT / ".env")
    loaded: dict[str, str] = {}
    if not path.is_file():
        return loaded
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if not key:
            continue
        loaded[key] = value
        if override or key not in os.environ:
            os.environ[key] = value
    return loaded


@dataclass(slots=True)
class Settings:
    mode: str = "mock"
    llm_base_url: str = "https://generativelanguage.googleapis.com/v1beta/openai/"
    llm_api_key: str = ""
    llm_model: str = "gemini-2.5-flash"
    keenable_api_key: str = ""
    treg_token: str = ""
    treg_run_budget_usd: float = 0.10
    workspace_root: Path = field(default_factory=lambda: REPO_ROOT)
    household_dir: Path = field(default_factory=lambda: REPO_ROOT / "household")
    fixtures_dir: Path = field(default_factory=lambda: REPO_ROOT / "fixtures")
    runs_dir: Path = field(default_factory=lambda: REPO_ROOT / "runs")
    approvals_dir: Path = field(default_factory=lambda: REPO_ROOT / "approvals")
    sandbox_port: int = 8766
    dashboard_port: int = 8765
    poll_interval_seconds: float = 10.0
    demo_step_delay: float = 1.5
    step_delay_seconds: float = 0.0

    @property
    def stop_file(self) -> Path:
        return self.workspace_root / "STOP"

    @classmethod
    def from_env(cls, workspace_root: Path | None = None) -> "Settings":
        root = (workspace_root or REPO_ROOT).resolve()
        load_dotenv(root / ".env")
        mode = os.environ.get("RECALL_SENTRY_MODE", "mock").strip().lower() or "mock"
        if mode not in ("mock", "live"):
            mode = "mock"

        def _resolve_dir(env_name: str, default_rel: str) -> Path:
            raw = os.environ.get(env_name, "").strip()
            p = Path(raw) if raw else Path(default_rel)
            return p if p.is_absolute() else (root / p)

        return cls(
            mode=mode,
            llm_base_url=os.environ.get(
                "LLM_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai/"
            ).strip(),
            llm_api_key=os.environ.get("LLM_API_KEY", "").strip(),
            llm_model=os.environ.get("LLM_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash",
            keenable_api_key=os.environ.get("KEENABLE_API_KEY", "").strip(),
            treg_token=os.environ.get("TREG_TOKEN", "").strip(),
            treg_run_budget_usd=float(os.environ.get("RECALL_SENTRY_TREG_BUDGET_USD", "0.10") or "0.10"),
            workspace_root=root,
            household_dir=_resolve_dir("RECALL_SENTRY_HOUSEHOLD_DIR", "household"),
            fixtures_dir=_resolve_dir("RECALL_SENTRY_FIXTURES_DIR", "fixtures"),
            runs_dir=_resolve_dir("RECALL_SENTRY_RUNS_DIR", "runs"),
            approvals_dir=_resolve_dir("RECALL_SENTRY_APPROVALS_DIR", "approvals"),
            sandbox_port=int(os.environ.get("RECALL_SENTRY_SANDBOX_PORT", "8766") or "8766"),
            dashboard_port=int(os.environ.get("RECALL_SENTRY_DASHBOARD_PORT", "8765") or "8765"),
            poll_interval_seconds=float(
                os.environ.get("WATCH_INTERVAL")
                or os.environ.get("RECALL_SENTRY_POLL_INTERVAL_SECONDS")
                or "10"
            ),
            demo_step_delay=float(os.environ.get("DEMO_STEP_DELAY", "1.5") or "1.5"),
            step_delay_seconds=0.0,
        )
