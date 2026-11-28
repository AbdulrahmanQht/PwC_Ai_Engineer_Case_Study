import os
import tomllib
from pathlib import Path

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator


class ConfigError(Exception):
    """Bad or missing configuration (CLI exits with code 2)."""


class _Section(BaseModel):
    model_config = ConfigDict(
        extra="forbid"
    )  # a typo in the TOML is an error, not ignored


class LLMConfig(_Section):
    base_url: str
    investigator_model: str
    reviewer_model: str
    timeout_seconds: int = Field(gt=0)
    max_retries: int = Field(ge=0)
    temperature: float = Field(ge=0)
    max_output_tokens: int = Field(gt=0)
    thinking: bool = False


class LimitsConfig(_Section):
    max_file_bytes: int = Field(gt=0)
    max_files_considered: int = Field(gt=0)
    max_chunk_chars: int = Field(gt=0)
    max_total_chars: int = Field(gt=0)
    max_model_calls: int = Field(gt=0)
    reserved_for_review: int = Field(ge=0)
    max_candidates_per_review_call: int = Field(gt=0)
    max_repo_size_mb: int = Field(gt=0)
    clone_timeout_seconds: int = Field(gt=0)
    preflight_timeout_seconds: int = Field(gt=0)

    @model_validator(mode="after")
    def _reserve_fits_budget(self):
        if self.reserved_for_review >= self.max_model_calls:
            raise ValueError("reserved_for_review must be smaller than max_model_calls")
        return self


class SelectionConfig(_Section):
    ignore_dirs: list[str]
    deprioritize_dirs: list[str]
    review_config_files: bool
    config_file_patterns: list[str]
    config_exclude_names: list[str]


class EvidenceConfig(_Section):
    max_line_span: int = Field(gt=0)
    max_quote_chars: int = Field(gt=0)
    min_quote_chars: int = Field(gt=0)


class LanguageConfig(_Section):
    extensions: list[str]
    categories: list[str]
    prompt_hints: str


class Config(_Section):
    llm: LLMConfig
    limits: LimitsConfig
    selection: SelectionConfig
    evidence: EvidenceConfig
    languages: dict[str, LanguageConfig]


def load_config(path: Path | str = "config.toml") -> Config:
    path = Path(path)
    if not path.is_file():
        raise ConfigError(
            f"Config file not found: {path} (copy config.example.toml to config.toml)"
        )
    try:
        with path.open("rb") as f:
            return Config.model_validate(tomllib.load(f))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in {path}: {exc}") from exc
    except ValidationError as exc:
        raise ConfigError(f"Invalid config in {path}:\n{exc}") from exc


def get_api_key() -> str:
    """DeepSeek key from the environment (or a local .env). Never from the TOML."""
    load_dotenv()
    key = os.getenv("DEEPSEEK_API_KEY")
    if not key:
        raise ConfigError(
            "DEEPSEEK_API_KEY is not set (put it in your environment or a .env file)"
        )
    return key


def get_github_token() -> str | None:
    """Optional GitHub token from the environment (or a local .env)."""
    load_dotenv()
    return os.getenv("GITHUB_TOKEN") or None
