"""Configuration, read from .env only.

The API key is a SecretStr so it renders as '**********' in reprs, logs
and tracebacks. Exactly one place unwraps it: harness/client.py. Nothing
else in this project may call get_secret_value(), and a test asserts the
key never reaches the audit log or any result file.
"""

import pathlib

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=REPO_ROOT / ".env", extra="ignore"
    )

    openai_api_key: SecretStr = SecretStr("")

    # Phase 3 pilot and Phase 4 full run. run_model is replaced with a
    # dated snapshot before the full run; the alias floats and is not a pin.
    pilot_model: str = "gpt-6-luna"
    run_model: str = "gpt-6.1-terra"

    budget_ceiling_usd: float = 50.00
    openai_timeout_seconds: float = 30.0
    max_agent_steps: int = 6

    audit_log_path: str = "logs/audit.jsonl"
    ledger_path: str = "results/ledger.json"
    runs_dir: str = "results/runs"

    def key_present(self) -> bool:
        """Whether a key is configured. Never reveals any part of it."""
        return bool(self.openai_api_key.get_secret_value().strip())


settings = Settings()
