from pathlib import Path

import typer

from repo_security_reviewer.config import (
    ConfigError,
    get_api_key,
    get_github_token,
    load_config,
)
from repo_security_reviewer.llm_client import DeepSeekClient
from repo_security_reviewer.logging_setup import end_logging, setup_logging
from repo_security_reviewer.pipeline import run_review
from repo_security_reviewer.repo_source import GitHubSource
from repo_security_reviewer.schemas import Status

app = typer.Typer(
    add_completion=False,
    help="Review a public GitHub repository for security issues.",
)

EXIT_CODES = {Status.COMPLETED: 0, Status.INCOMPLETE: 3, Status.FAILED: 1}


@app.command()
def review(
    url: str = typer.Argument(..., help="Public GitHub repository URL"),
    config: Path = typer.Option(Path("config.toml"), "--config", help="Path to TOML config"),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write JSON report here"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="DEBUG console logging"),
) -> None:
    setup_logging(verbose)
    try:
        try:
            cfg = load_config(config)
            api_key = get_api_key()
        except ConfigError as exc:
            typer.echo(f"Configuration error: {exc}", err=True)
            raise typer.Exit(code=2) from exc

        llm = DeepSeekClient(cfg.llm, cfg.limits, api_key)
        source = GitHubSource(cfg, get_github_token())
        report = run_review(url, cfg, llm, source)

        text = report.model_dump_json(indent=2)
        if output:
            try:
                output.write_text(text + "\n", encoding="utf-8")
            except OSError as exc:
                typer.echo(f"Cannot write {output}: {exc}", err=True)
                raise typer.Exit(code=2) from exc
        else:
            typer.echo(text)  # report on stdout; logs go to stderr and logs/
        raise typer.Exit(code=EXIT_CODES[report.status])
    finally:
        end_logging()