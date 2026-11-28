import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

_configured = False


class UTCFormatter(logging.Formatter):
    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        dt = datetime.fromtimestamp(record.created).astimezone()
        if datefmt:
            return dt.strftime(datefmt)
        return (
            f"{dt.strftime('%b %d, %Y %I:%M:%S')}."
            f"{int(record.msecs):03d} {dt.strftime('%p')}"
        )


def setup_logging(verbose: bool = False, log_dir: str = "logs") -> Path:
    global _configured

    Path(log_dir).mkdir(parents=True, exist_ok=True)
    log_file = Path(log_dir) / f"{datetime.now(timezone.utc):%Y-%m-%d}.log"

    formatter = UTCFormatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)-24s | %(message)s"
    )

    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    console_handler = logging.StreamHandler(sys.stderr)

    level = logging.DEBUG if verbose else logging.INFO
    for handler in (file_handler, console_handler):
        handler.setLevel(level)
        handler.setFormatter(formatter)

    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(level)
    root.addHandler(file_handler)
    root.addHandler(console_handler)

    for noisy in ("httpx", "httpcore", "httpcore2", "httpx2", "openai"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    if not _configured:
        root.info("RUN START")
        _configured = True

    return log_file


def logger(name: str | None = None) -> logging.Logger:
    if not _configured:
        setup_logging()

    if name is None:
        frame = sys._getframe(1)
        name = frame.f_globals.get("__name__", "app")

    return logging.getLogger(name)


def end_logging() -> None:
    """Write a clean separator at the end of the current run."""
    root = logging.getLogger()
    sep = "-" * 80 + "\n"
    for handler in root.handlers:
        if isinstance(handler, logging.StreamHandler):
            handler.stream.write(sep)
            handler.flush()
