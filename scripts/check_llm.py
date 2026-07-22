from __future__ import annotations

import argparse
import json
import sys
from urllib.error import URLError
from urllib.request import urlopen


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Check local Ollama availability.")
    parser.add_argument("--base-url", default="http://127.0.0.1:11434", help="Ollama base URL.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    tags_url = args.base_url.rstrip("/") + "/api/tags"
    try:
        with urlopen(tags_url, timeout=5) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except URLError as exc:
        print(f"Ollama is not reachable at {tags_url}: {exc.reason}", file=sys.stderr)
        return 1
    except TimeoutError:
        print(f"Ollama did not answer at {tags_url} within 5 seconds.", file=sys.stderr)
        return 1

    models = payload.get("models", [])
    print(f"Ollama is reachable: {args.base_url}")
    if not models:
        print("No local models found yet.")
        return 0

    print("Local models:")
    for model in models:
        name = model.get("name") or model.get("model") or "unknown"
        size = model.get("size")
        size_text = f" ({size} bytes)" if size else ""
        print(f"- {name}{size_text}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
