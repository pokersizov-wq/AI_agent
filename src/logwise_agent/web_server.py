from __future__ import annotations

import argparse
import html
import json
import re
import threading
import traceback
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlparse

from .forensic_runner import ForensicTriageRunner
from .investigation_agent import InvestigationAgent
from .llm_client import (
    DEFAULT_LLM_TIMEOUT_SECONDS,
    DEFAULT_MAX_EVIDENCE_CHARS,
    DEFAULT_OLLAMA_ENDPOINT,
    DEFAULT_OLLAMA_MODEL,
    LlmConfig,
    is_local_llm_endpoint,
)
from .timestamping import parse_timestamp


DEFAULT_PORT = 8765
SUPPORTED_LOG_SUFFIXES = (".log", ".txt", ".out", ".err", ".trace", ".zip", ".tar", ".tgz", ".gz")
PLACEHOLDER_VALUES = {"", "-", "—", "нет", "skip", "пропустить", "n/a", "na", "none", "null"}


class WebTriageServer(ThreadingHTTPServer):
    def __init__(self, server_address: tuple[str, int], workspace_root: Path) -> None:
        super().__init__(server_address, WebTriageHandler)
        self.workspace_root = workspace_root.resolve()
        self.allowed_files: set[Path] = set()


class WebTriageHandler(BaseHTTPRequestHandler):
    server: WebTriageServer

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/":
            self._send_html(render_index())
            return
        if parsed.path == "/health":
            self._send_json({"ok": True})
            return
        if parsed.path == "/file":
            self._send_file(parsed.query)
            return
        self._send_html(render_not_found(), status=404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path != "/api/triage":
            self._send_json({"ok": False, "errors": ["Unknown endpoint."]}, status=404)
            return

        try:
            payload = self._read_json()
            errors, normalized = validate_payload(payload, self.server.workspace_root)
            if errors:
                self._send_json({"ok": False, "errors": errors}, status=400)
                return

            result = ForensicTriageRunner(max_code_hits=normalized["max_code_hits"]).run(
                logs_path=normalized["logs_path"],
                repo_paths=normalized["repo_paths"],
                out_root=normalized["out_root"],
                timestamp=normalized["timestamp"],
                window_minutes=normalized["window_minutes"],
                description=normalized["description"],
                expected_behavior=normalized["expected_behavior"],
                incident_id=normalized["incident_id"],
                keywords=normalized["keywords"],
            )
            self.server.allowed_files.update(
                {
                    result.evidence_pack_path.resolve(),
                    result.errors_path.resolve(),
                    result.correlated_path.resolve(),
                }
            )
            llm_payload = {"enabled": normalized["run_llm"], "ok": None}
            if normalized["run_llm"]:
                try:
                    investigation = InvestigationAgent().run(
                        evidence=result,
                        repo_paths=normalized["repo_paths"],
                        config=normalized["llm_config"],
                    )
                    self.server.allowed_files.update(
                        {
                            investigation.answer_path.resolve(),
                            investigation.trace_path.resolve(),
                            investigation.steps_path.resolve(),
                            investigation.quality_path.resolve(),
                        }
                    )
                    llm_payload = {
                        "enabled": True,
                        "ok": True,
                        "mode": "investigation",
                        "answerFile": str(investigation.answer_path),
                        "traceFile": str(investigation.trace_path),
                        "stepsFile": str(investigation.steps_path),
                        "qualityFile": str(investigation.quality_path),
                        "answerUrl": file_url(investigation.answer_path),
                        "traceUrl": file_url(investigation.trace_path),
                        "stepsUrl": file_url(investigation.steps_path),
                        "qualityUrl": file_url(investigation.quality_path),
                        "preview": preview_file(investigation.answer_path),
                        "metadata": investigation.metadata,
                        "quality": investigation.quality.to_dict(),
                        "blocked": investigation.quality.blocked,
                    }
                except Exception as llm_exc:
                    error_path = result.incident_dir / "llm_error.txt"
                    error_path.write_text(str(llm_exc).rstrip() + "\n", encoding="utf-8")
                    self.server.allowed_files.add(error_path.resolve())
                    llm_payload = {
                        "enabled": True,
                        "ok": False,
                        "error": str(llm_exc),
                        "errorFile": str(error_path),
                        "errorUrl": file_url(error_path),
                    }
            self._send_json(
                {
                    "ok": True,
                    "notices": normalized["notices"],
                    "llm": llm_payload,
                    "incidentDir": str(result.incident_dir),
                    "evidencePack": str(result.evidence_pack_path),
                    "errorsFile": str(result.errors_path),
                    "correlatedFile": str(result.correlated_path),
                    "evidenceUrl": file_url(result.evidence_pack_path),
                    "errorsUrl": file_url(result.errors_path),
                    "correlatedUrl": file_url(result.correlated_path),
                    "summary": {
                        "logsConsidered": len(result.log_paths),
                        "timeWindowLines": len(result.time_window_lines),
                        "errorLines": len(result.error_lines),
                        "correlatedLines": len(result.correlated_lines),
                        "identifiers": len(result.identifiers),
                        "codeHits": len(result.code_hits),
                        "codeInvestigations": len(result.code_investigations),
                        "gaps": len(result.gaps),
                    },
                    "gaps": list(result.gaps),
                    "preview": preview_file(result.evidence_pack_path),
                }
            )
        except Exception as exc:
            self._send_json(
                {
                    "ok": False,
                    "errors": [f"Unexpected server error: {exc}"],
                    "debug": traceback.format_exc(limit=6),
                },
                status=500,
            )

    def log_message(self, format: str, *args) -> None:
        return

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw) if raw.strip() else {}

    def _send_html(self, content: str, status: int = 200) -> None:
        body = content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, query: str) -> None:
        params = parse_qs(query)
        raw_path = params.get("path", [""])[0]
        path = Path(raw_path)
        try:
            resolved = path.resolve()
        except OSError:
            self._send_html(render_not_found(), status=404)
            return
        if not (is_inside(resolved, self.server.workspace_root) or resolved in self.server.allowed_files) or not resolved.is_file():
            self._send_html(render_not_found(), status=404)
            return
        body = resolved.read_text(encoding="utf-8", errors="replace")
        escaped = html.escape(body)
        self._send_html(render_file_view(resolved, escaped))


def validate_payload(payload: dict, workspace_root: Path) -> tuple[list[str], dict]:
    errors: list[str] = []
    notices: list[str] = []

    logs_raw = clean_text(payload.get("logsPath", ""))
    repo_lines = split_lines(payload.get("repoPaths", ""))
    out_raw = clean_text(payload.get("outRoot", "incidents")) or "incidents"
    timestamp = clean_text(payload.get("timestamp", ""))
    description = clean_text(payload.get("description", ""))
    expected = clean_text(payload.get("expectedBehavior", ""))
    incident_id = clean_text(payload.get("incidentId", ""))
    keywords = tuple(split_lines(payload.get("keywords", "")))
    run_llm = parse_bool(payload.get("runLlm"))
    llm_endpoint = clean_text(payload.get("llmEndpoint", DEFAULT_OLLAMA_ENDPOINT)) or DEFAULT_OLLAMA_ENDPOINT
    llm_model = clean_text(payload.get("llmModel", DEFAULT_OLLAMA_MODEL)) or DEFAULT_OLLAMA_MODEL

    logs_path = validate_path_field(logs_raw, "Путь к логам", errors, must_exist=True, notices=notices)
    if logs_path and logs_path.is_file() and not has_supported_log_suffix(logs_path):
        errors.append("Путь к логам должен быть папкой или файлом .log/.txt/.zip/.tar/.tar.gz/.tgz.")

    repo_paths: list[Path] = []
    if not repo_lines:
        errors.append("Укажи хотя бы один репозиторий с кодом.")
    for index, raw in enumerate(repo_lines, start=1):
        repo_path = validate_path_field(raw, f"Репозиторий {index}", errors, must_exist=True, notices=notices)
        if repo_path and not repo_path.is_dir():
            errors.append(f"Репозиторий {index} должен быть папкой.")
        if repo_path:
            repo_paths.append(repo_path)

    out_root = validate_path_field(out_raw, "Папка для инцидентов", errors, must_exist=False, notices=notices)
    if out_root is None:
        out_root = workspace_root / "incidents"
    elif not out_root.is_absolute():
        out_root = (workspace_root / out_root).resolve()

    if is_placeholder(description) or len(description) < 8:
        errors.append("Описание проблемы должно быть осмысленным, минимум 8 символов.")
    if is_placeholder(expected) or len(expected) < 8:
        errors.append("Ожидаемое поведение должно быть осмысленным, минимум 8 символов.")

    if timestamp and parse_timestamp(timestamp) is None:
        errors.append("Timestamp не распознан. Примеры: 2026-07-20 15:31:07 или 20.07 15:31:07.532.")

    if incident_id and not re.fullmatch(r"[A-Za-z0-9._-]{3,80}", incident_id):
        errors.append("ID инцидента может содержать только латиницу, цифры, точку, дефис и подчеркивание, 3-80 символов.")

    window_minutes = parse_int(payload.get("windowMinutes"), default=5)
    if window_minutes < 1 or window_minutes > 180:
        errors.append("Окно времени должно быть от 1 до 180 минут.")

    max_code_hits = parse_int(payload.get("maxCodeHits"), default=80)
    if max_code_hits < 1 or max_code_hits > 300:
        errors.append("Лимит совпадений по коду должен быть от 1 до 300.")

    llm_timeout_seconds = parse_int(payload.get("llmTimeoutSeconds"), default=DEFAULT_LLM_TIMEOUT_SECONDS)
    if llm_timeout_seconds < 30 or llm_timeout_seconds > 3600:
        errors.append("Timeout LLM должен быть от 30 до 3600 секунд.")

    max_evidence_chars = parse_int(payload.get("maxEvidenceChars"), default=DEFAULT_MAX_EVIDENCE_CHARS)
    if max_evidence_chars < 20_000 or max_evidence_chars > 200_000:
        errors.append("Лимит evidence для LLM должен быть от 20000 до 200000 символов.")

    if run_llm:
        if is_placeholder(llm_model) or " " in llm_model or len(llm_model) > 120:
            errors.append("Модель LLM должна быть именем без пробелов, например qwen3:8b.")
        if not is_local_llm_endpoint(llm_endpoint):
            errors.append("Endpoint LLM должен быть локальным HTTP-адресом, например http://127.0.0.1:11434/api/chat.")

    return errors, {
        "logs_path": logs_path,
        "repo_paths": tuple(repo_paths),
        "out_root": out_root,
        "notices": tuple(notices),
        "timestamp": timestamp or None,
        "window_minutes": window_minutes,
        "description": description,
        "expected_behavior": expected,
        "incident_id": incident_id or None,
        "keywords": keywords,
        "max_code_hits": max_code_hits,
        "run_llm": run_llm,
        "llm_config": LlmConfig(
            endpoint=llm_endpoint,
            model=llm_model,
            timeout_seconds=llm_timeout_seconds,
            max_evidence_chars=max_evidence_chars,
        ),
    }


def validate_path_field(
    raw: str,
    label: str,
    errors: list[str],
    must_exist: bool,
    notices: list[str] | None = None,
) -> Path | None:
    value = clean_path(raw)
    if is_placeholder(value):
        errors.append(f"{label}: укажи настоящий путь, значение `{raw or 'пусто'}` не подходит.")
        return None
    if value != value.strip() or "  " in value:
        errors.append(f"{label}: проверь пробелы в начале, конце или внутри пути.")
        return None
    path = Path(value).expanduser()
    if must_exist and not path.exists():
        corrected_path = find_existing_path_candidate(path)
        if corrected_path:
            if notices is not None:
                notices.append(f"{label}: файл `{path}` не найден, использую `{corrected_path}`.")
            return corrected_path.resolve()
        errors.append(f"{label}: путь не найден.")
        return None
    return path.resolve() if path.is_absolute() or path.exists() else path


def find_existing_path_candidate(path: Path) -> Path | None:
    value = str(path)
    if value.lower().endswith(".tar"):
        candidate = Path(value + ".gz")
        if candidate.exists():
            return candidate
    return None


def clean_text(value: object) -> str:
    return str(value or "").strip()


def clean_path(value: object) -> str:
    text = clean_text(value)
    if (text.startswith('"') and text.endswith('"')) or (text.startswith("'") and text.endswith("'")):
        text = text[1:-1]
    return text.strip()


def split_lines(value: object) -> list[str]:
    return [line.strip() for line in str(value or "").splitlines() if line.strip()]


def is_placeholder(value: str) -> bool:
    return value.strip().lower() in PLACEHOLDER_VALUES


def has_supported_log_suffix(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith(SUPPORTED_LOG_SUFFIXES) or name.endswith(".tar.gz")


def parse_int(value: object, default: int) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def parse_bool(value: object) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on", "да"}


def is_inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def file_url(path: Path) -> str:
    return f"/file?path={quote(str(path), safe='')}"


def preview_file(path: Path, max_chars: int = 12_000) -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    return text[:max_chars]


def render_index() -> str:
    return """<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Logwise Agent</title>
  <style>
    :root {
      color-scheme: light;
      --ink: #1b1f23;
      --muted: #637083;
      --line: #d7dde5;
      --panel: #ffffff;
      --page: #f4f7fb;
      --accent: #0b6e69;
      --accent-dark: #084f4b;
      --danger: #b42318;
      --ok: #18794e;
      --code: #101828;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: "Segoe UI", Arial, sans-serif;
      background: var(--page);
      color: var(--ink);
      letter-spacing: 0;
    }
    header {
      background: #ffffff;
      border-bottom: 1px solid var(--line);
    }
    .shell {
      width: min(1280px, calc(100vw - 40px));
      margin: 0 auto;
    }
    .topbar {
      min-height: 72px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 24px;
    }
    h1 {
      margin: 0;
      font-size: 24px;
      font-weight: 700;
    }
    .subtitle {
      margin: 4px 0 0;
      color: var(--muted);
      font-size: 14px;
    }
    main {
      padding: 24px 0 36px;
    }
    .layout {
      display: grid;
      grid-template-columns: minmax(420px, 520px) minmax(0, 1fr);
      gap: 20px;
      align-items: start;
    }
    section {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 18px;
    }
    h2 {
      margin: 0 0 16px;
      font-size: 18px;
      font-weight: 700;
    }
    .field {
      margin-bottom: 14px;
    }
    label {
      display: flex;
      align-items: baseline;
      justify-content: space-between;
      gap: 12px;
      font-size: 14px;
      font-weight: 650;
      margin-bottom: 6px;
    }
    .required { color: var(--danger); font-weight: 700; }
    .hint {
      color: var(--muted);
      font-size: 12px;
      line-height: 1.4;
      margin-top: 5px;
    }
    .subheading {
      margin: 18px 0 12px;
      font-size: 15px;
      font-weight: 700;
    }
    .checkbox-row {
      justify-content: flex-start;
      align-items: center;
      gap: 9px;
      margin: 0 0 8px;
    }
    input, textarea {
      width: 100%;
      border: 1px solid #b9c2cf;
      border-radius: 6px;
      background: #fff;
      color: var(--ink);
      font: inherit;
      font-size: 14px;
      padding: 10px 11px;
      outline: none;
    }
    input[type="checkbox"] {
      width: 17px;
      height: 17px;
      padding: 0;
      accent-color: var(--accent);
    }
    textarea {
      min-height: 88px;
      resize: vertical;
      line-height: 1.4;
    }
    input:focus, textarea:focus {
      border-color: var(--accent);
      box-shadow: 0 0 0 3px rgba(11, 110, 105, 0.14);
    }
    .row {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 12px;
    }
    .actions {
      display: flex;
      align-items: center;
      gap: 10px;
      margin-top: 18px;
    }
    button {
      border: 0;
      border-radius: 6px;
      background: var(--accent);
      color: #fff;
      font: inherit;
      font-size: 14px;
      font-weight: 700;
      padding: 10px 14px;
      cursor: pointer;
    }
    button:hover { background: var(--accent-dark); }
    button:disabled {
      background: #98a2b3;
      cursor: wait;
    }
    .secondary {
      background: #e9eef5;
      color: var(--ink);
    }
    .secondary:hover { background: #dce4ee; }
    .status {
      color: var(--muted);
      font-size: 13px;
    }
    .messages {
      display: grid;
      gap: 8px;
      margin-bottom: 14px;
    }
    .message {
      border-radius: 6px;
      padding: 10px 12px;
      font-size: 13px;
      line-height: 1.4;
    }
    .message.error {
      background: #fff1f0;
      border: 1px solid #ffccc7;
      color: #842029;
    }
    .message.ok {
      background: #edf9f2;
      border: 1px solid #bce5cb;
      color: #0f5132;
    }
    .message.notice {
      background: #f4f8ff;
      border: 1px solid #bfd7ff;
      color: #26466f;
    }
    .summary {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 10px;
      margin-bottom: 16px;
    }
    .metric {
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 12px;
      min-height: 74px;
    }
    .metric strong {
      display: block;
      font-size: 22px;
      line-height: 1;
      margin-bottom: 8px;
    }
    .metric span {
      color: var(--muted);
      font-size: 12px;
    }
    .links {
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      margin: 12px 0 16px;
    }
    a.link {
      display: inline-flex;
      align-items: center;
      min-height: 34px;
      border: 1px solid #b9c2cf;
      border-radius: 6px;
      color: var(--accent-dark);
      text-decoration: none;
      font-size: 13px;
      font-weight: 700;
      padding: 7px 10px;
      background: #fff;
    }
    .preview {
      border: 1px solid #101828;
      background: var(--code);
      color: #e6edf3;
      border-radius: 8px;
      padding: 14px;
      max-height: 560px;
      overflow: auto;
      white-space: pre-wrap;
      font-family: Consolas, "Courier New", monospace;
      font-size: 12px;
      line-height: 1.45;
    }
    .answer {
      border: 1px solid var(--line);
      border-radius: 8px;
      background: #ffffff;
      color: var(--ink);
      padding: 14px;
      margin-bottom: 16px;
      max-height: 520px;
      overflow: auto;
      white-space: pre-wrap;
      font-size: 13px;
      line-height: 1.55;
    }
    .empty {
      border: 1px dashed #aeb8c6;
      border-radius: 8px;
      color: var(--muted);
      padding: 22px;
      line-height: 1.5;
      background: #fbfcfe;
    }
    @media (max-width: 960px) {
      .layout { grid-template-columns: 1fr; }
      .row { grid-template-columns: 1fr; }
      .summary { grid-template-columns: 1fr 1fr; }
    }
    @media (max-width: 560px) {
      .shell { width: min(100vw - 24px, 1280px); }
      .summary { grid-template-columns: 1fr; }
      .topbar { align-items: flex-start; flex-direction: column; padding: 16px 0; }
    }
  </style>
</head>
<body>
  <header>
    <div class="shell topbar">
      <div>
        <h1>Logwise Agent</h1>
        <p class="subtitle">Локальный сбор evidence pack для расследования инцидентов</p>
      </div>
      <div class="status" id="health">localhost</div>
    </div>
  </header>
  <main class="shell">
    <div class="layout">
      <section>
        <h2>Новый инцидент</h2>
        <div id="messages" class="messages"></div>
        <form id="triageForm" novalidate>
          <div class="field">
            <label for="logsPath">Путь к логам <span class="required">*</span></label>
            <input id="logsPath" name="logsPath" placeholder="C:\\logs\\incident-123.tar.gz">
            <div class="hint">Файл или папка: .log, .txt, .zip, .tar, .tar.gz, .tgz. Не вводи “-” для пропуска.</div>
          </div>
          <div class="field">
            <label for="repoPaths">Репозитории с кодом <span class="required">*</span></label>
            <textarea id="repoPaths" name="repoPaths" placeholder="C:\\Users\\User\\IdeaProjects\\cash-core&#10;C:\\Users\\User\\IdeaProjects\\plugins"></textarea>
            <div class="hint">Один путь на строку. Это должны быть локальные папки с исходным кодом.</div>
          </div>
          <div class="row">
            <div class="field">
              <label for="timestamp">Timestamp</label>
              <input id="timestamp" name="timestamp" placeholder="2026-07-20 15:31:07">
              <div class="hint">Можно оставить пустым, но пакет будет шумнее. Еще формат: 20.07 15:31:07.532.</div>
            </div>
            <div class="field">
              <label for="windowMinutes">Окно, минут</label>
              <input id="windowMinutes" name="windowMinutes" type="number" min="1" max="180" value="5">
              <div class="hint">Сколько минут брать до и после timestamp.</div>
            </div>
          </div>
          <div class="field">
            <label for="description">Описание проблемы <span class="required">*</span></label>
            <textarea id="description" name="description" placeholder="Что сделал пользователь и что пошло не так"></textarea>
          </div>
          <div class="field">
            <label for="expectedBehavior">Ожидаемое поведение <span class="required">*</span></label>
            <textarea id="expectedBehavior" name="expectedBehavior" placeholder="Как система должна была себя повести"></textarea>
          </div>
          <div class="row">
            <div class="field">
              <label for="outRoot">Папка инцидентов</label>
              <input id="outRoot" name="outRoot" value="incidents">
              <div class="hint">Относительный путь считается от папки проекта.</div>
            </div>
            <div class="field">
              <label for="incidentId">ID инцидента</label>
              <input id="incidentId" name="incidentId" placeholder="incident-123">
              <div class="hint">Опционально: латиница, цифры, точка, дефис, подчеркивание.</div>
            </div>
          </div>
          <div class="row">
            <div class="field">
              <label for="keywords">Доп. ключевые слова</label>
              <textarea id="keywords" name="keywords" placeholder="SetMarkConsumer&#10;Duplicate key"></textarea>
            </div>
            <div class="field">
              <label for="maxCodeHits">Лимит совпадений по коду</label>
              <input id="maxCodeHits" name="maxCodeHits" type="number" min="1" max="300" value="80">
              <div class="hint">Обычно 50-100 достаточно.</div>
            </div>
          </div>
          <div class="subheading">LLM расследование</div>
          <div class="field">
            <label class="checkbox-row" for="runLlm">
              <input id="runLlm" name="runLlm" type="checkbox">
              Провести расследование через LLM и локальные инструменты
            </label>
            <div class="hint">Нужна локально запущенная Ollama. LLM сможет запрашивать поиск по логам и коду, а агент сохранит trace шагов.</div>
          </div>
          <div class="row">
            <div class="field">
              <label for="llmEndpoint">LLM endpoint</label>
              <input id="llmEndpoint" name="llmEndpoint" value="http://127.0.0.1:11434/api/chat">
              <div class="hint">Локальный адрес Ollama API.</div>
            </div>
            <div class="field">
              <label for="llmModel">Модель</label>
              <input id="llmModel" name="llmModel" value="qwen3:8b">
              <div class="hint">Например qwen3:8b. Модель должна быть скачана в Ollama.</div>
            </div>
          </div>
          <div class="row">
            <div class="field">
              <label for="llmTimeoutSeconds">Timeout LLM, секунд</label>
              <input id="llmTimeoutSeconds" name="llmTimeoutSeconds" type="number" min="30" max="3600" value="600">
            </div>
            <div class="field">
              <label for="maxEvidenceChars">Лимит evidence для LLM</label>
              <input id="maxEvidenceChars" name="maxEvidenceChars" type="number" min="20000" max="200000" value="60000">
            </div>
          </div>
          <div class="actions">
            <button id="submitBtn" type="submit">Собрать evidence pack</button>
            <button class="secondary" type="button" id="demoBtn">Заполнить демо</button>
            <span class="status" id="runStatus"></span>
          </div>
        </form>
      </section>
      <section>
        <h2>Результат</h2>
        <div id="result">
          <div class="empty">После запуска здесь появятся сводка, ссылки на файлы и первые строки evidence pack.</div>
        </div>
      </section>
    </div>
  </main>
  <script>
    const form = document.getElementById('triageForm');
    const messages = document.getElementById('messages');
    const result = document.getElementById('result');
    const submitBtn = document.getElementById('submitBtn');
    const runStatus = document.getElementById('runStatus');
    const demoBtn = document.getElementById('demoBtn');

    demoBtn.addEventListener('click', () => {
      document.getElementById('logsPath').value = 'examples\\\\mark_sale.log';
      document.getElementById('repoPaths').value = 'examples\\\\demo_repo';
      document.getElementById('timestamp').value = '2026-06-07 13:45:12';
      document.getElementById('windowMinutes').value = '5';
      document.getElementById('description').value = 'Не работает продажа маркированного товара';
      document.getElementById('expectedBehavior').value = 'Марка должна продаваться, если она не была продана ранее';
      document.getElementById('outRoot').value = 'incidents';
      document.getElementById('incidentId').value = 'web-demo-mark-sale';
      document.getElementById('keywords').value = 'SetMarkConsumer';
      document.getElementById('maxCodeHits').value = '80';
      document.getElementById('runLlm').checked = false;
      document.getElementById('llmEndpoint').value = 'http://127.0.0.1:11434/api/chat';
      document.getElementById('llmModel').value = 'qwen3:8b';
      document.getElementById('llmTimeoutSeconds').value = '600';
      document.getElementById('maxEvidenceChars').value = '60000';
      messages.innerHTML = '';
    });

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      messages.innerHTML = '';
      result.innerHTML = '<div class="empty">Идет анализ. Для больших архивов это может занять несколько минут.</div>';
      runStatus.textContent = document.getElementById('runLlm').checked ? 'анализ + расследование LLM...' : 'запуск...';
      submitBtn.disabled = true;

      const payload = Object.fromEntries(new FormData(form).entries());
      try {
        const response = await fetch('/api/triage', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify(payload)
        });
        const data = await response.json();
        if (!data.ok) {
          showErrors(data.errors || ['Не удалось запустить анализ.']);
          result.innerHTML = '<div class="empty">Исправь поля формы и запусти снова.</div>';
          return;
        }
        showOk('Evidence pack собран.', data.notices || []);
        renderResult(data);
      } catch (error) {
        showErrors(['Сервер не ответил: ' + error]);
      } finally {
        runStatus.textContent = '';
        submitBtn.disabled = false;
      }
    });

    function showErrors(errors) {
      messages.innerHTML = errors.map(text => `<div class="message error">${escapeHtml(text)}</div>`).join('');
    }

    function showOk(text, notices = []) {
      const noticeHtml = notices.map(item => `<div class="message notice">${escapeHtml(item)}</div>`).join('');
      messages.innerHTML = `<div class="message ok">${escapeHtml(text)}</div>${noticeHtml}`;
    }

    function renderResult(data) {
      const s = data.summary;
      const gaps = (data.gaps || []).map(gap => `<li>${escapeHtml(gap)}</li>`).join('');
      const llm = data.llm || {};
      const llmLinks = llm.ok ? `
          <a class="link" href="${llm.answerUrl}" target="_blank">Ответ LLM</a>
          ${llm.traceUrl ? `<a class="link" href="${llm.traceUrl}" target="_blank">Ход расследования</a>` : ''}
          ${llm.stepsUrl ? `<a class="link" href="${llm.stepsUrl}" target="_blank">Шаги инструментов</a>` : ''}
          ${llm.qualityUrl ? `<a class="link" href="${llm.qualityUrl}" target="_blank">Проверка качества</a>` : ''}
        ` : '';
      const llmPanel = llm.enabled && llm.ok ? `
        <div class="subheading">Расследование LLM</div>
        ${llm.blocked ? `<div class="message error">Финальный ответ заблокирован quality gate. Открой “Проверка качества” и “Ход расследования”.</div>` : ''}
        <div class="answer">${escapeHtml(llm.preview || '')}</div>
      ` : '';
      const llmError = llm.enabled && llm.ok === false
        ? `<div class="message error">LLM не ответила: ${escapeHtml(llm.error || 'неизвестная ошибка')}</div>`
        : '';
      result.innerHTML = `
        <div class="summary">
          ${metric(s.logsConsidered, 'логов учтено')}
          ${metric(s.errorLines, 'строк ошибок')}
          ${metric(s.codeHits, 'совпадений в коде')}
          ${metric(s.codeInvestigations, 'подозрительных мест')}
          ${metric(s.identifiers, 'идентификаторов')}
          ${metric(s.correlatedLines, 'связанных строк')}
          ${metric(s.gaps, 'пробелов данных')}
        </div>
        <div class="links">
          <a class="link" href="${data.evidenceUrl}" target="_blank">Evidence pack</a>
          <a class="link" href="${data.errorsUrl}" target="_blank">Ошибки около времени</a>
          <a class="link" href="${data.correlatedUrl}" target="_blank">Связанные события</a>
          ${llmLinks}
        </div>
        <div class="field">
          <label>Папка инцидента</label>
          <input readonly value="${escapeAttr(data.incidentDir)}">
        </div>
        ${llmPanel}
        ${llmError}
        ${gaps ? `<div class="message error"><strong>Что не хватает:</strong><ul>${gaps}</ul></div>` : ''}
        <div class="preview">${escapeHtml(data.preview || '')}</div>
      `;
    }

    function metric(value, label) {
      return `<div class="metric"><strong>${escapeHtml(String(value))}</strong><span>${escapeHtml(label)}</span></div>`;
    }

    function escapeHtml(value) {
      return String(value).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
    }

    function escapeAttr(value) {
      return escapeHtml(value).replace(/`/g, '&#96;');
    }
  </script>
</body>
</html>"""


def render_file_view(path: Path, escaped_content: str) -> str:
    return f"""<!doctype html>
<html lang="ru">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(path.name)}</title>
  <style>
    body {{ margin: 0; background: #101828; color: #e6edf3; font-family: Consolas, "Courier New", monospace; }}
    header {{ padding: 14px 18px; background: #ffffff; color: #1b1f23; border-bottom: 1px solid #d7dde5; font-family: "Segoe UI", Arial, sans-serif; }}
    main {{ padding: 18px; white-space: pre-wrap; line-height: 1.45; font-size: 13px; }}
    .path {{ color: #637083; font-size: 13px; margin-top: 4px; }}
  </style>
</head>
<body>
  <header>
    <strong>{html.escape(path.name)}</strong>
    <div class="path">{html.escape(str(path))}</div>
  </header>
  <main>{escaped_content}</main>
</body>
</html>"""


def render_not_found() -> str:
    return "<!doctype html><html><body><h1>Not found</h1></body></html>"


def run_server(host: str, port: int, workspace_root: Path, open_browser: bool) -> None:
    server = WebTriageServer((host, port), workspace_root)
    url = f"http://{host}:{port}"
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    print(f"Logwise Agent web UI: {url}")
    print("Press Ctrl+C to stop.")
    server.serve_forever()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the local Logwise Agent web UI.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--workspace-root", type=Path, default=Path.cwd())
    parser.add_argument("--no-open", action="store_true", help="Do not open browser automatically.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    run_server(args.host, args.port, args.workspace_root, open_browser=not args.no_open)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
