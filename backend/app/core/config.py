"""Central settings — env-based, no secrets hardcoded."""
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

_ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"
_ENV_FILE = str(_ROOT_ENV) if _ROOT_ENV.exists() else ".env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=_ENV_FILE, extra="ignore")

    app_name: str = "AegisAI"
    database_url: str = "sqlite:///./aegisai.db"
    api_key: str = ""

    # Optional LLM API Keys for in-app agent reasoning
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    openrouter_api_key: str = ""
    custom_llm_api_key: str = ""
    custom_llm_base_url: str = ""
    ai_provider: str = "auto"  # auto | openai | anthropic | gemini | openrouter | custom
    ai_model: str = ""

    log_level: str = "INFO"
    evidence_dir: str = "./artifacts"
    max_artifact_bytes: int = 1_048_576
    rate_limit_per_min: int = 30


settings = Settings()
