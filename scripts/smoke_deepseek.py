import os
import sys

from dotenv import load_dotenv

from openai import OpenAI
from repo_security_reviewer.logging_setup import logger, end_logging

load_dotenv()
log = logger()


def main() -> int:
    api_key = os.getenv("DEEPSEEK_API_KEY")
    if not api_key:
        log.error("DEEPSEEK_API_KEY is not set")
        return 1
    log.info("API key found (value not logged)")

    client = OpenAI(
        api_key=api_key,
        base_url="https://api.deepseek.com",
        timeout=30,
        max_retries=0,
    )

    try:
        if len(sys.argv) < 2:
            # No model given: list the models available to this account.
            log.info("Listing models")
            for m in client.models.list():
                print(m.id)
            log.info("Model list OK")
            return 0

        model = sys.argv[1]
        log.info("Calling chat completion | model=%s", model)
        resp = client.chat.completions.create(
            model=model,
            messages=[
                {
                    "role": "system",
                    "content": 'Reply with json only. Example output: {"ok": true}',
                },
                {"role": "user", "content": "Give me the json now."},
            ],
            response_format={"type": "json_object"},
            max_tokens=64,
        )
    except Exception:
        log.exception("DeepSeek request failed")
        return 1

    content = resp.choices[0].message.content
    if not content:
        log.warning("Model returned EMPTY content")
    log.info("finish_reason=%s | usage=%s", resp.choices[0].finish_reason, resp.usage)
    print(repr(content))
    return 0


if __name__ == "__main__":

    try:
        sys.exit(main())
    finally:
        end_logging()
