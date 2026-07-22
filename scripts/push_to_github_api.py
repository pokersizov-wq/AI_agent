from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen


DEFAULT_REPO = "pokersizov-wq/AI_agent"
EXCLUDED_DIRS = {
    ".git",
    ".mypy_cache",
    ".pytest_cache",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "venv",
}
EXCLUDED_FILES = {"report.md"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo"}


class GitHubApi:
    def __init__(self, token: str, repo: str) -> None:
        self.base_url = "https://api.github.com"
        self.repo_path = f"/repos/{repo}"
        self.headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "User-Agent": "logwise-agent-bootstrap",
            "X-GitHub-Api-Version": "2022-11-28",
        }

    def request(self, method: str, path: str, payload: dict | None = None) -> dict:
        return self._request(method, f"{self.repo_path}{path}", payload)

    def request_api(self, method: str, path: str, payload: dict | None = None) -> dict:
        return self._request(method, path, payload)

    def _request(self, method: str, path: str, payload: dict | None = None) -> dict:
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        request = Request(f"{self.base_url}{path}", data=body, headers=self.headers, method=method)
        try:
            with urlopen(request, timeout=30) as response:
                data = response.read()
                return json.loads(data.decode("utf-8")) if data else {}
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"GitHub API error {exc.code} for {method} {path}: {detail}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create one GitHub commit without a local git executable.")
    parser.add_argument("--repo", default=DEFAULT_REPO, help="GitHub repo in owner/name format.")
    parser.add_argument("--branch", default="main", help="Branch to create or update.")
    parser.add_argument("--message", default="Initial MVP", help="Commit message.")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Project root to upload.")
    parser.add_argument("--dry-run", action="store_true", help="Only list files that would be uploaded.")
    args = parser.parse_args(argv)

    root = args.root.resolve()
    files = collect_files(root)
    if args.dry_run:
        for file_path in files:
            print(file_path.relative_to(root).as_posix())
        print(f"files={len(files)}")
        return 0

    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        print("GITHUB_TOKEN is not set.", file=sys.stderr)
        return 2

    api = GitHubApi(token=token, repo=args.repo)
    try:
        user = validate_token(api)
        print(f"Authenticated as {user}")
    except RuntimeError as exc:
        print(str(exc), file=sys.stderr)
        return 3

    parent_sha, base_tree_sha = get_branch_state(api, args.branch)
    delete_paths: tuple[str, ...] = ()
    if parent_sha is None and base_tree_sha is None and repository_is_empty(api):
        print("Repository is empty; creating a bootstrap commit first.")
        parent_sha, base_tree_sha, bootstrap_path = bootstrap_empty_repository(api, args.branch)
        delete_paths = (bootstrap_path,)

    tree_sha = create_tree(api, root, files, base_tree_sha, delete_paths=delete_paths)
    commit_payload = {
        "message": args.message,
        "tree": tree_sha,
        "parents": [parent_sha] if parent_sha else [],
    }
    commit_sha = api.request("POST", "/git/commits", commit_payload)["sha"]

    if parent_sha:
        api.request("PATCH", f"/git/refs/heads/{args.branch}", {"sha": commit_sha})
    else:
        api.request("POST", "/git/refs", {"ref": f"refs/heads/{args.branch}", "sha": commit_sha})

    print(f"Pushed commit {commit_sha} to {args.repo}@{args.branch}")
    return 0


def collect_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if should_skip(relative):
            continue
        files.append(path)
    return sorted(files, key=lambda item: item.relative_to(root).as_posix())


def should_skip(relative: Path) -> bool:
    parts = set(relative.parts)
    if parts & EXCLUDED_DIRS:
        return True
    if any(part.endswith(".egg-info") for part in relative.parts):
        return True
    if relative.name in EXCLUDED_FILES or relative.suffix in EXCLUDED_SUFFIXES:
        return True
    if relative.parts and relative.parts[0] == "incidents" and relative.as_posix() != "incidents/.gitkeep":
        return True
    return False


def get_branch_state(api: GitHubApi, branch: str) -> tuple[str | None, str | None]:
    try:
        ref = api.request("GET", f"/git/ref/heads/{branch}")
    except RuntimeError as exc:
        message = str(exc)
        if "GitHub API error 404" in message or "GitHub API error 409" in message and "Git Repository is empty" in message:
            return None, None
        raise
    parent_sha = ref["object"]["sha"]
    commit = api.request("GET", f"/git/commits/{parent_sha}")
    return parent_sha, commit["tree"]["sha"]


def repository_is_empty(api: GitHubApi) -> bool:
    try:
        api.request("GET", "/git/refs")
    except RuntimeError as exc:
        message = str(exc)
        if "GitHub API error 409" in message and "Git Repository is empty" in message:
            return True
        raise
    return False


def bootstrap_empty_repository(api: GitHubApi, branch: str) -> tuple[str, str, str]:
    bootstrap_path = ".github/logwise-agent-bootstrap.txt"
    response = api.request(
        "PUT",
        f"/contents/{quote(bootstrap_path, safe='/')}",
        {
            "message": "Initialize repository",
            "branch": branch,
            "content": base64.b64encode(b"bootstrap\n").decode("ascii"),
        },
    )
    commit_sha = response["commit"]["sha"]
    commit = api.request("GET", f"/git/commits/{commit_sha}")
    return commit_sha, commit["tree"]["sha"], bootstrap_path


def validate_token(api: GitHubApi) -> str:
    try:
        response = api.request_api("GET", "/user")
    except RuntimeError as exc:
        message = str(exc)
        if "GitHub API error 401" in message:
            raise RuntimeError(
                "GitHub rejected GITHUB_TOKEN: bad credentials. "
                "Create a new token, copy it fully, and make sure it has Contents: Read and write for this repository."
            ) from exc
        raise
    return response.get("login", "unknown user")


def create_tree(
    api: GitHubApi,
    root: Path,
    files: list[Path],
    base_tree_sha: str | None,
    delete_paths: tuple[str, ...] = (),
) -> str:
    entries = []
    for delete_path in delete_paths:
        entries.append({"path": delete_path, "mode": "100644", "type": "blob", "sha": None})
    for file_path in files:
        content = file_path.read_bytes()
        blob = api.request(
            "POST",
            "/git/blobs",
            {
                "content": base64.b64encode(content).decode("ascii"),
                "encoding": "base64",
            },
        )
        entries.append(
            {
                "path": file_path.relative_to(root).as_posix(),
                "mode": "100644",
                "type": "blob",
                "sha": blob["sha"],
            }
        )
    payload = {"tree": entries}
    if base_tree_sha:
        payload["base_tree"] = base_tree_sha
    return api.request("POST", "/git/trees", payload)["sha"]


if __name__ == "__main__":
    raise SystemExit(main())
