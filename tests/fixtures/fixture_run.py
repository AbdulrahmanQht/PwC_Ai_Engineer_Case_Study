from pathlib import Path
from repo_security_reviewer.config import load_config, get_api_key
from repo_security_reviewer.llm_client import DeepSeekClient
from repo_security_reviewer.pipeline import run_review
from repo_security_reviewer.repo_source import LocalDirSource

cfg = load_config()
llm = DeepSeekClient(cfg.llm, cfg.limits, get_api_key())
source = LocalDirSource("tests/fixtures/vulnerable_repo", cfg)
report = run_review("local://vulnerable_repo", cfg, llm, source)
Path("scratch_report.json").write_text(
    report.model_dump_json(indent=2) + "\n", encoding="utf-8"
)
print(report.status, len(report.findings))

EXPECTED = {
    ("app/views.py", 10),
    ("app/views.py", 15),
    ("app/views.py", 20),
    ("app/db.py", 4),
    ("app/db.py", 9),
    ("app/db.py", 14),
    ("app/utils.py", 11),
    ("app/utils.py", 15),
    ("app/utils.py", 19),
    ("config/settings.py", 1),
    ("config/settings.py", 2),
}

for run in range(3):
    llm = DeepSeekClient(cfg.llm, cfg.limits, get_api_key())
    report = run_review("local://vulnerable_repo", cfg, llm, source)
    missing = sorted(
        e
        for e in EXPECTED
        if not any(
            f.file_path == e[0] and f.line_start <= e[1] <= f.line_end
            for f in report.findings
        )
    )
    print(run + 1, report.status.value, len(report.findings), "missed:", missing)