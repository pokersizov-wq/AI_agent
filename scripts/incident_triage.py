from __future__ import annotations

import argparse
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from logwise_agent.forensic_runner import ForensicTriageRunner  # noqa: E402
from logwise_agent.investigation_agent import InvestigationAgent  # noqa: E402
from logwise_agent.llm_client import (  # noqa: E402
    DEFAULT_LLM_TIMEOUT_SECONDS,
    DEFAULT_MAX_EVIDENCE_CHARS,
    DEFAULT_OLLAMA_ENDPOINT,
    DEFAULT_OLLAMA_MODEL,
    LlmConfig,
    OllamaLlmClient,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build an evidence pack from logs, repositories, and git history for local LLM analysis."
    )
    parser.add_argument("--logs", required=True, type=Path, help="Log file, folder, zip, tar, tgz, or tar.gz archive.")
    parser.add_argument(
        "--repos",
        required=True,
        nargs="+",
        type=Path,
        help="One or more source repositories or parent folders to search.",
    )
    parser.add_argument("--out", required=True, type=Path, help="Output root for incident folders.")
    parser.add_argument("--incident-id", help="Optional stable incident directory name.")
    parser.add_argument("--timestamp", help="Target timestamp, for example 2026-06-07 13:45:12.")
    parser.add_argument("--window-minutes", type=int, default=5, help="Minutes before and after timestamp.")
    parser.add_argument("--description", help="Actual problem description.")
    parser.add_argument("--expected", help="Expected behavior.")
    parser.add_argument("--keyword", action="append", default=[], help="Extra search keyword. Can be repeated.")
    parser.add_argument("--max-code-hits", type=int, default=80, help="Maximum code hits in evidence pack.")
    parser.add_argument("--llm", action="store_true", help="Ask local Ollama to review the evidence pack.")
    parser.add_argument("--llm-review-only", action="store_true", help="Use one-shot evidence review instead of tool-driven investigation.")
    parser.add_argument("--llm-endpoint", default=DEFAULT_OLLAMA_ENDPOINT, help="Local Ollama chat API endpoint.")
    parser.add_argument("--llm-model", default=DEFAULT_OLLAMA_MODEL, help="Local Ollama model name.")
    parser.add_argument("--llm-timeout-seconds", type=int, default=DEFAULT_LLM_TIMEOUT_SECONDS, help="LLM timeout.")
    parser.add_argument("--max-evidence-chars", type=int, default=DEFAULT_MAX_EVIDENCE_CHARS, help="Evidence characters sent to LLM.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logs_path = args.logs.resolve()
    repo_paths = tuple(path.resolve() for path in args.repos)
    if not logs_path.exists():
        print(f"Logs path does not exist: {logs_path}", file=sys.stderr)
        return 1
    missing_repos = [str(path) for path in repo_paths if not path.exists()]
    if missing_repos:
        print("Repository path does not exist: " + ", ".join(missing_repos), file=sys.stderr)
        return 1

    result = ForensicTriageRunner(max_code_hits=args.max_code_hits).run(
        logs_path=logs_path,
        repo_paths=repo_paths,
        out_root=args.out.resolve(),
        timestamp=args.timestamp,
        window_minutes=args.window_minutes,
        description=args.description,
        expected_behavior=args.expected,
        incident_id=args.incident_id,
        keywords=tuple(args.keyword),
    )
    print(f"Incident directory: {result.incident_dir}")
    print(f"Evidence pack: {result.evidence_pack_path}")
    print(f"Errors excerpt: {result.errors_path}")
    print(f"Correlated events: {result.correlated_path}")
    print(f"Logs considered: {len(result.log_paths)}")
    print(f"Identifiers found: {len(result.identifiers)}")
    print(f"Code hits found: {len(result.code_hits)}")
    print(f"Gaps: {len(result.gaps)}")
    if args.llm:
        try:
            llm_config = LlmConfig(
                endpoint=args.llm_endpoint,
                model=args.llm_model,
                timeout_seconds=args.llm_timeout_seconds,
                max_evidence_chars=args.max_evidence_chars,
            )
            if args.llm_review_only:
                review = OllamaLlmClient().review_evidence(
                    evidence_pack_path=result.evidence_pack_path,
                    incident_dir=result.incident_dir,
                    config=llm_config,
                )
                print(f"LLM answer: {review.answer_path}")
            else:
                investigation = InvestigationAgent().run(evidence=result, repo_paths=repo_paths, config=llm_config)
                print(f"Investigation answer: {investigation.answer_path}")
                print(f"Investigation trace: {investigation.trace_path}")
        except Exception as exc:
            error_path = result.incident_dir / "llm_error.txt"
            error_path.write_text(str(exc).rstrip() + "\n", encoding="utf-8")
            print(f"LLM failed: {exc}", file=sys.stderr)
            print(f"LLM error: {error_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
