from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .forensic_runner import ForensicTriageRunner
from .incident_runner import IncidentRunner
from .investigation_agent import InvestigationAgent
from .llm_client import (
    DEFAULT_LLM_TIMEOUT_SECONDS,
    DEFAULT_MAX_EVIDENCE_CHARS,
    DEFAULT_OLLAMA_ENDPOINT,
    DEFAULT_OLLAMA_MODEL,
    LlmConfig,
    OllamaLlmClient,
)
from .web_server import run_server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="logwise-agent",
        description="Analyze logs, connect stack traces to source code, and produce triage reports.",
    )
    subparsers = parser.add_subparsers(dest="command")

    analyze = subparsers.add_parser("analyze", help="Analyze logs or archives against a source repository.")
    input_group = analyze.add_mutually_exclusive_group(required=True)
    input_group.add_argument("--source", type=Path, help="Path to a log file, log directory, zip, tar, tar.gz, or tgz.")
    input_group.add_argument("--log", type=Path, help="Path to a single log file.")
    input_group.add_argument("--archive", type=Path, help="Path to a zip, tar, tar.gz, or tgz archive.")
    analyze.add_argument("--repo", required=True, type=Path, help="Path to the source repository.")
    analyze.add_argument("--out", type=Path, help="Optional path for the markdown report.")
    analyze.add_argument("--incident-root", type=Path, default=Path("incidents"), help="Directory for incident workspaces.")
    analyze.add_argument("--incident-id", help="Optional stable incident directory name.")
    analyze.add_argument("--description", help="Short problem description.")
    analyze.add_argument("--expected", help="Expected behavior for this scenario.")
    analyze.add_argument("--max-results", type=int, default=12, help="Maximum code references to include.")

    triage = subparsers.add_parser("triage", help="Build an evidence pack for local LLM investigation.")
    triage.add_argument("--logs", required=True, type=Path, help="Log file, folder, zip, tar, tgz, or tar.gz archive.")
    triage.add_argument("--repos", required=True, nargs="+", type=Path, help="One or more repositories to search.")
    triage.add_argument("--out", required=True, type=Path, help="Output root for incident folders.")
    triage.add_argument("--incident-id", help="Optional stable incident directory name.")
    triage.add_argument("--timestamp", help="Target timestamp, for example 2026-06-07 13:45:12.")
    triage.add_argument("--window-minutes", type=int, default=5, help="Minutes before and after timestamp.")
    triage.add_argument("--description", help="Actual problem description.")
    triage.add_argument("--expected", help="Expected behavior.")
    triage.add_argument("--keyword", action="append", default=[], help="Extra search keyword. Can be repeated.")
    triage.add_argument("--max-code-hits", type=int, default=80, help="Maximum code hits in evidence pack.")
    triage.add_argument("--llm", action="store_true", help="Ask local Ollama to review the evidence pack.")
    triage.add_argument("--llm-review-only", action="store_true", help="Use one-shot evidence review instead of tool-driven investigation.")
    triage.add_argument("--llm-endpoint", default=DEFAULT_OLLAMA_ENDPOINT, help="Local Ollama chat API endpoint.")
    triage.add_argument("--llm-model", default=DEFAULT_OLLAMA_MODEL, help="Local Ollama model name.")
    triage.add_argument("--llm-timeout-seconds", type=int, default=DEFAULT_LLM_TIMEOUT_SECONDS, help="LLM timeout.")
    triage.add_argument("--max-evidence-chars", type=int, default=DEFAULT_MAX_EVIDENCE_CHARS, help="Evidence characters sent to LLM.")

    web = subparsers.add_parser("web", help="Run the local web UI.")
    web.add_argument("--host", default="127.0.0.1", help="Host to bind.")
    web.add_argument("--port", type=int, default=8765, help="Port to bind.")
    web.add_argument("--workspace-root", type=Path, default=Path.cwd(), help="Project workspace root.")
    web.add_argument("--no-open", action="store_true", help="Do not open browser automatically.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "triage":
        return run_triage(args)

    if args.command == "web":
        run_server(
            host=args.host,
            port=args.port,
            workspace_root=args.workspace_root.resolve(),
            open_browser=not args.no_open,
        )
        return 0

    if args.command != "analyze":
        parser.print_help()
        return 2

    source_path = (args.source or args.log or args.archive).resolve()
    repo_path = args.repo.resolve()
    if not source_path.exists():
        print(f"Source does not exist: {source_path}", file=sys.stderr)
        return 1
    if not repo_path.exists():
        print(f"Repository path does not exist: {repo_path}", file=sys.stderr)
        return 1

    run = IncidentRunner(max_results=args.max_results).run(
        source_path=source_path,
        repo_path=repo_path,
        incident_root=args.incident_root.resolve(),
        description=args.description,
        expected_behavior=args.expected,
        incident_id=args.incident_id,
    )
    if args.out:
        report = run.report_path.read_text(encoding="utf-8")
        args.out.write_text(report, encoding="utf-8")
        print(f"Report written to {args.out.resolve()}")
    print(f"Incident workspace: {run.incident_dir}")
    print(f"Incident report: {run.report_path}")
    print(f"Logs extracted: {len(run.result.artifacts)}")
    print(f"Error events found: {len(run.result.events)}")
    print(f"Code references found: {len(run.result.references)}")
    return 0


def run_triage(args: argparse.Namespace) -> int:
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
