"""Central settings — env-based, no secrets hardcoded."""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "AegisAI"
    database_url: str = "sqlite:///./aegisai.db"
    api_key: str = ""

    # Optional LLM API Keys for in-app agent reasoning
    openai_api_key: str = ""
    anthropic_api_key: str = ""
    gemini_api_key: str = ""
    openrouter_api_key: str = ""
    ai_provider: str = "auto"  # auto | openai | anthropic | gemini | openrouter
    ai_model: str = ""

    log_level: str = "INFO"
    evidence_dir: str = "./artifacts"
    max_artifact_bytes: int = 1_048_576
    rate_limit_per_min: int = 30


settings = Settings()
