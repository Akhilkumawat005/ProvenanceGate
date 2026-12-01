from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    admin_database_url: str = (
        "postgresql://pgate_admin:pgate_admin_dev_pass@127.0.0.1:5433/provenancegate"
    )
    reader_database_url: str = (
        "postgresql://pgate_reader:pgate_reader_dev_pass@127.0.0.1:5433/provenancegate"
    )
    policy_path: str | None = None
    demo_embedder: str = "hash"
    vector_dim: int = 384
    embedding_model: str = "BAAI/bge-small-en-v1.5"
    hnsw_iterative_scan: str = "relaxed_order"
    hnsw_max_scan_tuples: int = 20000

    # Provider-agnostic OpenAI-compatible LLM settings (works with Ollama, OpenAI, Gemini compat)
    llm_base_url: str = "http://127.0.0.1:11434/v1"
    llm_api_key: str | None = None
    llm_model: str = "qwen2.5:7b"
    llm_timeout_seconds: float = 30.0
    llm_max_retries: int = 2
    agent_max_turns: int = 6


settings = Settings()