from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .answer_quality import (
    AnswerQualityReport,
    build_quality_repair_prompt,
    evaluate_investigation_answer,
    render_quality_report,
)
from .investigation_tools import InvestigationToolbox
from .llm_client import LlmConfig, OllamaLlmClient, compact_evidence
from .triage_models import TriageEvidence


INVESTIGATION_SYSTEM_PROMPT = """Ты локальный AI-агент расследования инцидентов.
Ты не должен угадывать по неполному evidence pack. Ты можешь запрашивать локальные инструменты поиска по коду и логам.

Ключевые правила:
- Все выводы о коде должны иметь `file:line`.
- Все выводы о логах должны иметь `log:line`.
- Разделяй факты из обращения, факты из логов, факты из кода и гипотезы.
- Если гипотеза не проверена инструментом, так и помечай: `не проверено`.
- Не цепляйся за первый найденный ценовой класс, если сценарий содержит UI/control-flow шаги.
- Если в обращении есть окно подтверждения возраста и повторный скан КМ, проверь flow: `processBarcode`, `processScannedMark`, `processScannedExciseForAdd`, затем расчет цены.

Формат ответа в раундах расследования:
Верни JSON без markdown-блока.
Для запроса инструментов:
{
  "thought": "что проверяешь и зачем",
  "tool_calls": [
    {"tool": "search_code", "args": {"query": "processBarcode", "path_contains": "ciggy", "max_results": 8}},
    {"tool": "open_code", "args": {"path": "C:/repo/File.java", "line": 75, "context_lines": 30}},
    {"tool": "find_callers", "args": {"symbol": "processScannedMark", "path_contains": "touch2", "max_results": 8}},
    {"tool": "search_logs", "args": {"query": "08.07 07:01", "max_results": 20}}
  ]
}

Когда данных достаточно:
{
  "final_answer": "markdown-ответ по структуре, указанной пользователем"
}
"""


FINAL_STRUCTURE_PROMPT = """Сформируй финальное заключение на русском языке.

Структура:
## Короткий вывод
Уверенность: высокая / средняя / низкая.

## Факты из обращения
Только то, что пришло из Incident context.

## Факты из логов
Только строки из логов с `log:line` или явное указание, что логовых подтверждений нет.

## Факты из кода
Пункты с `file:line`.

## Причинная цепочка
Входное событие -> UI/dialog branch -> передача barcode/MarkData/validatedMark -> расчет цены -> addPosition.
У каждого подтвержденного шага должен быть `file:line`.

## Проверенные гипотезы
Для каждой: статус `подтверждена / опровергнута / не проверено`, факты, что проверить дальше.

## Наиболее вероятная причина
Не обобщай. Укажи конкретное место разрыва цепочки или честно напиши, что место разрыва не доказано.

## Что запросить/проверить дальше
Конкретные логи, настройки, SQL, тест, ветка кода.

## Черновик для разработки
Краткий текст для передачи разработчику.
"""


@dataclass(frozen=True)
class InvestigationRun:
    answer_path: Path
    trace_path: Path
    steps_path: Path
    quality_path: Path
    content: str
    steps: tuple[dict[str, Any], ...]
    metadata: dict[str, Any]
    quality: AnswerQualityReport


class InvestigationAgent:
    def __init__(self, llm_client: OllamaLlmClient | None = None) -> None:
        self.llm_client = llm_client or OllamaLlmClient()

    def run(
        self,
        evidence: TriageEvidence,
        repo_paths: tuple[Path, ...],
        config: LlmConfig,
        max_rounds: int = 4,
        max_tool_calls_per_round: int = 5,
        max_repair_rounds: int = 2,
    ) -> InvestigationRun:
        incident_dir = evidence.incident_dir
        intermediate_dir = incident_dir / "intermediate"
        intermediate_dir.mkdir(parents=True, exist_ok=True)

        toolbox = InvestigationToolbox(repo_paths=repo_paths, log_paths=evidence.log_paths)
        evidence_text = evidence.evidence_pack_path.read_text(encoding="utf-8", errors="replace")
        initial_prompt = build_initial_prompt(evidence_text, config.max_evidence_chars)

        messages: list[dict[str, str]] = [
            {"role": "system", "content": INVESTIGATION_SYSTEM_PROMPT},
            {"role": "user", "content": initial_prompt},
        ]
        steps: list[dict[str, Any]] = []
        final_answer: str | None = None

        for round_number in range(1, max_rounds + 1):
            request_path = intermediate_dir / f"investigation_round_{round_number}_request.json"
            request_path.write_text(
                json.dumps({"messages": messages}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            response = self.llm_client.chat(messages, config)
            response_path = intermediate_dir / f"investigation_round_{round_number}_response.json"
            response_path.write_text(json.dumps(response.payload, ensure_ascii=False, indent=2), encoding="utf-8")

            parsed = parse_json_response(response.content)
            if isinstance(parsed.get("final_answer"), str) and parsed["final_answer"].strip():
                final_answer = parsed["final_answer"].strip()
                steps.append(
                    {
                        "round": round_number,
                        "thought": parsed.get("thought", ""),
                        "final": True,
                        "response": response.content,
                        "tool_results": [],
                    }
                )
                break

            tool_calls = normalize_tool_calls(parsed.get("tool_calls"))[:max_tool_calls_per_round]
            if not tool_calls:
                messages.append({"role": "assistant", "content": response.content})
                messages.append(
                    {
                        "role": "user",
                        "content": "Ты не запросил инструменты. Сформируй финальное заключение обычным markdown, без JSON.\n\n"
                        + FINAL_STRUCTURE_PROMPT,
                    }
                )
                continue

            tool_results = [toolbox.execute(call).to_dict() for call in tool_calls]
            steps.append(
                {
                    "round": round_number,
                    "thought": parsed.get("thought", ""),
                    "final": False,
                    "tool_calls": tool_calls,
                    "tool_results": tool_results,
                }
            )
            messages.append({"role": "assistant", "content": response.content})
            messages.append({"role": "user", "content": render_tool_results_for_llm(tool_results)})

        if final_answer is None:
            messages.append({"role": "user", "content": FINAL_STRUCTURE_PROMPT + "\n\nВерни обычный markdown, без JSON."})
            final_request_path = intermediate_dir / "investigation_final_request.json"
            final_request_path.write_text(
                json.dumps({"messages": messages}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            response = self.llm_client.chat(messages, config)
            final_answer = response.content.strip()
            response_path = intermediate_dir / "investigation_final_response.json"
            response_path.write_text(json.dumps(response.payload, ensure_ascii=False, indent=2), encoding="utf-8")

        quality = evaluate_investigation_answer(final_answer, tuple(steps), evidence_text)
        for repair_round in range(1, max_repair_rounds + 1):
            if quality.passed:
                break
            messages.append({"role": "assistant", "content": final_answer})
            followup_calls = build_quality_followup_tool_calls(quality, tuple(steps))
            followup_results: list[dict[str, Any]] = []
            if followup_calls:
                followup_results = [toolbox.execute(call).to_dict() for call in followup_calls]
                steps.append(
                    {
                        "round": f"quality-followup-{repair_round}",
                        "thought": "Quality gate forced targeted investigation before rewriting the answer.",
                        "final": False,
                        "tool_calls": followup_calls,
                        "tool_results": followup_results,
                        "quality": quality.to_dict(),
                    }
                )
                messages.append({"role": "user", "content": render_quality_followup_for_llm(quality, followup_results)})
            repair_prompt = build_quality_repair_prompt(quality, final_answer)
            messages.append({"role": "user", "content": repair_prompt})
            repair_request_path = intermediate_dir / f"investigation_repair_{repair_round}_request.json"
            repair_request_path.write_text(
                json.dumps({"messages": messages, "quality": quality.to_dict()}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            response = self.llm_client.chat(messages, config)
            repair_response_path = intermediate_dir / f"investigation_repair_{repair_round}_response.json"
            repair_response_path.write_text(json.dumps(response.payload, ensure_ascii=False, indent=2), encoding="utf-8")
            parsed = parse_json_response(response.content)
            repaired_answer = parsed.get("final_answer") if isinstance(parsed.get("final_answer"), str) else response.content
            final_answer = repaired_answer.strip()
            quality = evaluate_investigation_answer(final_answer, tuple(steps), evidence_text)
            steps.append(
                {
                    "round": f"repair-{repair_round}",
                    "thought": "Quality gate requested a more specific final answer.",
                    "final": True,
                    "response": response.content,
                    "quality": quality.to_dict(),
                    "tool_results": [],
                }
            )

        metadata = {
            "created_at": datetime.now().astimezone().isoformat(),
            "endpoint": config.endpoint,
            "model": config.model,
            "rounds": len(steps),
            "source_evidence_pack": str(evidence.evidence_pack_path),
            "quality_passed": quality.passed,
            "quality_blocked": quality.blocked,
            "quality_issues": [issue.to_dict() for issue in quality.issues],
        }
        answer_path = incident_dir / "investigation_answer.md"
        trace_path = incident_dir / "investigation_trace.md"
        steps_path = intermediate_dir / "investigation_steps.json"
        quality_path = incident_dir / "investigation_quality_report.md"

        answer_path.write_text(render_answer(final_answer, metadata, quality), encoding="utf-8")
        steps_path.write_text(json.dumps(steps, ensure_ascii=False, indent=2), encoding="utf-8")
        trace_path.write_text(render_trace(steps, metadata), encoding="utf-8")
        quality_path.write_text(render_quality_report(quality), encoding="utf-8")

        return InvestigationRun(
            answer_path=answer_path,
            trace_path=trace_path,
            steps_path=steps_path,
            quality_path=quality_path,
            content=final_answer,
            steps=tuple(steps),
            metadata=metadata,
            quality=quality,
        )


def build_initial_prompt(evidence_pack: str, max_chars: int) -> str:
    evidence = compact_evidence(evidence_pack, max_chars=max_chars)
    return f"""Нужно расследовать инцидент, а не просто пересказать evidence pack.

Доступные инструменты:
- search_code(query, path_contains?, max_results?, context_lines?) - поиск по исходному коду.
- open_code(path, line, context_lines?) - открыть код вокруг строки.
- find_callers(symbol, path_contains?, max_results?, context_lines?) - найти вызовы метода/символа.
- search_logs(query, max_results?, context_lines?) - поиск по извлеченным логам.
- open_log(path, line, context_lines?) - открыть лог вокруг строки.

Сначала запроси инструменты, которые помогут проверить причинную цепочку. Не спеши с финальным ответом.

Evidence pack:

```markdown
{evidence}
```
"""


def render_tool_results_for_llm(tool_results: list[dict[str, Any]], max_chars: int = 45_000) -> str:
    text = json.dumps({"tool_results": tool_results}, ensure_ascii=False, indent=2)
    if len(text) > max_chars:
        text = text[:max_chars].rstrip() + "\n... truncated tool results ..."
    return "Результаты локальных инструментов:\n\n```json\n" + text + "\n```\n\nПродолжай расследование. Запроси еще инструменты или верни final_answer."


def build_quality_followup_tool_calls(
    quality: AnswerQualityReport,
    steps: tuple[dict[str, Any], ...],
) -> list[dict[str, Any]]:
    issue_codes = {issue.code for issue in quality.issues}
    calls: list[dict[str, Any]] = []

    needs_age_entry = bool(
        issue_codes
        & {
            "missing_age_dialog_entry_point",
            "wrong_process_barcode_owner",
            "wrong_flow_family",
        }
    )
    if needs_age_entry and not quality_followup_contains(steps, ("GoodsCiggyProcessor", "processBarcode")):
        calls.extend(
            [
                {
                    "tool": "search_code",
                    "args": {
                        "query": "processBarcode",
                        "path_contains": "GoodsCiggyProcessor.java",
                        "max_results": 12,
                        "context_lines": 25,
                    },
                },
                {
                    "tool": "search_code",
                    "args": {
                        "query": "isConfirmAgeDialogShowing",
                        "path_contains": "GoodsCiggyProcessor.java",
                        "max_results": 12,
                        "context_lines": 25,
                    },
                },
            ]
        )

    if issue_codes & {"missing_process_scanned_mark", "missing_age_dialog_entry_point", "wrong_flow_family"}:
        if not quality_followup_contains(steps, ("GoodsCiggyProcessor", "processScannedMark")):
            calls.append(
                {
                    "tool": "search_code",
                    "args": {
                        "query": "processScannedMark",
                        "path_contains": "GoodsCiggyProcessor.java",
                        "max_results": 12,
                        "context_lines": 25,
                    },
                }
            )

    if issue_codes & {"missing_process_scanned_excise_for_add", "missing_failure_mechanism", "wrong_flow_family"}:
        if not quality_followup_contains(steps, ("processScannedExciseForAdd",)):
            calls.extend(
                [
                    {
                        "tool": "search_code",
                        "args": {
                            "query": "processScannedExciseForAdd",
                            "path_contains": "GoodsCiggyPlugin.java",
                            "max_results": 12,
                            "context_lines": 25,
                        },
                    },
                    {
                        "tool": "find_callers",
                        "args": {
                            "symbol": "processScannedExciseForAdd",
                            "path_contains": "ciggy",
                            "max_results": 12,
                            "context_lines": 12,
                        },
                    },
                ]
            )

    if issue_codes & {"missing_failure_mechanism", "thin_root_cause", "root_cause_is_method_list"}:
        if not quality_followup_contains(steps, ("GoodsCiggyPlugin", "setCiggyPrice")):
            calls.append(
                {
                    "tool": "search_code",
                    "args": {
                        "query": "setCiggyPrice",
                        "path_contains": "GoodsCiggyPlugin.java",
                        "max_results": 12,
                        "context_lines": 25,
                    },
                }
            )

    return deduplicate_tool_calls(calls)[:6]


def render_quality_followup_for_llm(
    quality: AnswerQualityReport,
    tool_results: list[dict[str, Any]],
    max_chars: int = 55_000,
) -> str:
    issues = "\n".join(f"- {issue.severity} / {issue.code}: {issue.message}" for issue in quality.issues)
    text = json.dumps({"quality_forced_tool_results": tool_results}, ensure_ascii=False, indent=2)
    if len(text) > max_chars:
        text = text[:max_chars].rstrip() + "\n... truncated forced tool results ..."
    return f"""Quality gate не разрешил финальный ответ и запустил обязательное доисследование.

Проблемы quality gate:
{issues}

Новые результаты инструментов:

```json
{text}
```

Используй эти результаты как приоритетные факты. Для сценария Touch2/POS-Lenta с age dialog основная цепочка должна идти через `GoodsCiggyProcessor.processBarcode()`, затем `processScannedMark`, затем проверку перехода к `GoodsCiggyPlugin.processScannedExciseForAdd(validatedMark)`.
Если в результатах встречается SCO/self-checkout, не делай это основной цепочкой без прямого доказательства из обращения или логов.
"""


def contains_all(text: str, terms: tuple[str, ...]) -> bool:
    lower = text.lower()
    return all(term.lower() in lower for term in terms)


def quality_followup_contains(steps: tuple[dict[str, Any], ...], terms: tuple[str, ...]) -> bool:
    followup_steps = [step for step in steps if str(step.get("round", "")).startswith("quality-followup-")]
    return contains_all(json.dumps(followup_steps, ensure_ascii=False), terms)


def deduplicate_tool_calls(calls: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    unique: list[dict[str, Any]] = []
    for call in calls:
        key = json.dumps(call, sort_keys=True, ensure_ascii=False)
        if key in seen:
            continue
        seen.add(key)
        unique.append(call)
    return unique


def parse_json_response(content: str) -> dict[str, Any]:
    cleaned = content.strip()
    fenced = re.fullmatch(r"```(?:json)?\s*(.*?)\s*```", cleaned, re.DOTALL | re.IGNORECASE)
    if fenced:
        cleaned = fenced.group(1).strip()
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else {}
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(cleaned[start : end + 1])
                return parsed if isinstance(parsed, dict) else {}
            except json.JSONDecodeError:
                return {}
    return {}


def normalize_tool_calls(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    calls: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        tool = str(item.get("tool", "")).strip()
        args = item.get("args") if isinstance(item.get("args"), dict) else {}
        if tool:
            calls.append({"tool": tool, "args": args})
    return calls


def render_answer(content: str, metadata: dict[str, Any], quality: AnswerQualityReport | None = None) -> str:
    lines = [
        "# Investigation answer" if quality is None or quality.passed else "# Investigation blocked by quality gate",
        "",
        f"- Model: `{metadata.get('model')}`",
        f"- Endpoint: `{metadata.get('endpoint')}`",
        f"- Created at: `{metadata.get('created_at')}`",
        f"- Rounds: `{metadata.get('rounds')}`",
    ]
    if quality is not None:
        lines.append(f"- Quality gate: `{'passed' if quality.passed else 'failed'}`")
        lines.append(f"- Blocking: `{'true' if quality.blocked else 'false'}`")
    lines.append("")
    if quality is not None and not quality.passed:
        lines.append("## Quality Gate Block")
        lines.append("Финальный ответ запрещен: автоматическая проверка нашла blocking-проблемы. Ниже сохранен отклоненный ответ LLM для разбора.")
        lines.append("")
        recovery_rules = quality.to_dict().get("recoveryRules", [])
        if recovery_rules:
            lines.append("### Recovery Rules")
            lines.append("")
            for rule in recovery_rules:
                lines.append(f"- {rule}")
            lines.append("")
        lines.append("### Issues")
        lines.append("")
        for issue in quality.issues:
            lines.append(f"- `{issue.severity}` `{issue.code}`: {issue.message}")
        lines.append("")
    lines.extend([content.rstrip(), ""])
    return "\n".join(lines)


def render_trace(steps: list[dict[str, Any]], metadata: dict[str, Any]) -> str:
    lines = [
        "# Investigation trace",
        "",
        f"- Model: `{metadata.get('model')}`",
        f"- Created at: `{metadata.get('created_at')}`",
        f"- Evidence pack: `{metadata.get('source_evidence_pack')}`",
        "",
    ]
    for step in steps:
        lines.append(f"## Round {step.get('round')}")
        lines.append("")
        if step.get("thought"):
            lines.append(f"- Thought: {step.get('thought')}")
            lines.append("")
        if step.get("final"):
            lines.append("Final answer produced.")
            lines.append("")
            continue
        lines.append("### Tool calls")
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(step.get("tool_calls", []), ensure_ascii=False, indent=2))
        lines.append("```")
        lines.append("")
        lines.append("### Tool results")
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(step.get("tool_results", []), ensure_ascii=False, indent=2)[:30_000])
        lines.append("```")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
