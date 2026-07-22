from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen


DEFAULT_OLLAMA_ENDPOINT = "http://127.0.0.1:11434/api/chat"
DEFAULT_OLLAMA_MODEL = "qwen3:8b"
DEFAULT_LLM_TIMEOUT_SECONDS = 600
DEFAULT_MAX_EVIDENCE_CHARS = 60_000
PRIORITY_SECTION_HEADINGS = (
    "Incident context",
    "Code investigation facts",
    "Top stack traces and exceptions",
    "Correlation identifiers",
    "Domain search terms from incident description",
    "Missing information and caveats",
    "Log facts",
    "Code facts",
    "Git archaeology",
)


SYSTEM_PROMPT = """Ты локальный LLM-помощник технического эксперта.
Твоя задача - разбирать incident evidence pack по логам, коду и git-фактам.
Отделяй факты от гипотез. Не выдумывай commit, задачу, причину или поведение системы.
Если данных недостаточно, явно перечисли, что нужно запросить.
Любой вывод о коде должен ссылаться на конкретный `file:line` из evidence pack.
Не пересказывай общие слова вроде "обработка цен" без указания класса, метода или файла.
Пиши по-русски, кратко, но достаточно конкретно для передачи в разработку."""


@dataclass(frozen=True)
class LlmConfig:
    endpoint: str = DEFAULT_OLLAMA_ENDPOINT
    model: str = DEFAULT_OLLAMA_MODEL
    timeout_seconds: int = DEFAULT_LLM_TIMEOUT_SECONDS
    max_evidence_chars: int = DEFAULT_MAX_EVIDENCE_CHARS


@dataclass(frozen=True)
class LlmReview:
    answer_path: Path
    prompt_path: Path
    request_path: Path
    response_path: Path
    content: str
    metadata: dict


@dataclass(frozen=True)
class LlmChatResponse:
    content: str
    payload: dict


class OllamaLlmClient:
    def chat(self, messages: list[dict[str, str]], config: LlmConfig, options: dict | None = None) -> LlmChatResponse:
        request_payload = {
            "model": config.model,
            "messages": messages,
            "stream": False,
            "think": False,
            "options": {
                "temperature": 0.1,
                "num_ctx": 32768,
            },
        }
        if options:
            request_payload["options"].update(options)
        response_payload = self._post_json(config.endpoint, request_payload, timeout_seconds=config.timeout_seconds)
        return LlmChatResponse(content=extract_ollama_content(response_payload), payload=response_payload)

    def review_evidence(self, evidence_pack_path: Path, incident_dir: Path, config: LlmConfig) -> LlmReview:
        evidence = evidence_pack_path.read_text(encoding="utf-8", errors="replace")
        user_prompt = build_review_prompt(evidence, max_chars=config.max_evidence_chars)
        request_payload = {
            "model": config.model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "think": False,
            "options": {
                "temperature": 0.1,
                "num_ctx": 32768,
            },
        }

        intermediate_dir = incident_dir / "intermediate"
        intermediate_dir.mkdir(parents=True, exist_ok=True)
        request_path = intermediate_dir / "llm_request.json"
        response_path = intermediate_dir / "llm_response.json"
        prompt_path = incident_dir / "llm_prompt.md"
        answer_path = incident_dir / "llm_answer.md"

        prompt_path.write_text(user_prompt, encoding="utf-8")
        request_path.write_text(json.dumps(request_payload, ensure_ascii=False, indent=2), encoding="utf-8")

        response_payload = self._post_json(config.endpoint, request_payload, timeout_seconds=config.timeout_seconds)
        response_path.write_text(json.dumps(response_payload, ensure_ascii=False, indent=2), encoding="utf-8")

        content = extract_ollama_content(response_payload)
        metadata = {
            "created_at": datetime.now().astimezone().isoformat(),
            "endpoint": config.endpoint,
            "model": config.model,
            "prompt_chars": len(user_prompt),
            "response_chars": len(content),
            "prompt_eval_count": response_payload.get("prompt_eval_count"),
            "eval_count": response_payload.get("eval_count"),
            "total_duration": response_payload.get("total_duration"),
        }
        answer_path.write_text(render_answer(content, metadata), encoding="utf-8")
        return LlmReview(
            answer_path=answer_path,
            prompt_path=prompt_path,
            request_path=request_path,
            response_path=response_path,
            content=content,
            metadata=metadata,
        )

    def _post_json(self, endpoint: str, payload: dict, timeout_seconds: int) -> dict:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request = Request(
            endpoint,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urlopen(request, timeout=timeout_seconds) as response:
                return json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"LLM вернула HTTP {exc.code}: {detail}") from exc
        except URLError as exc:
            raise RuntimeError(
                "Не удалось подключиться к локальной LLM. Проверь, что Ollama запущена "
                f"и endpoint доступен: {endpoint}. Детали: {exc.reason}"
            ) from exc
        except TimeoutError as exc:
            raise RuntimeError(f"LLM не ответила за {timeout_seconds} секунд.") from exc
        except json.JSONDecodeError as exc:
            raise RuntimeError("LLM вернула ответ не в JSON-формате.") from exc


def build_review_prompt(evidence_pack: str, max_chars: int = DEFAULT_MAX_EVIDENCE_CHARS) -> str:
    evidence = compact_evidence(evidence_pack, max_chars=max_chars)
    return f"""Проанализируй evidence pack и дай итоговое заключение по инциденту.

Верни ответ в такой структуре:

## Короткий вывод
1-3 предложения: что вероятнее всего произошло. Укажи уверенность: высокая / средняя / низкая.

## Факты из обращения
Только то, что сообщил заказчик в описании и ожидании. Не называй эти пункты логами.

## Факты из логов
Только факты, которые прямо видны в логовых выдержках. Не переноси сюда цену 250/265, сценарные шаги или ожидание, если они есть только в Incident context.

## Факты из кода
Только факты, которые прямо видны в найденных фрагментах кода. Каждый пункт должен содержать `file:line`.

## Подозрительные места в коде
Таблица: `file:line` | почему место подозрительно | какой сценарий проверить.
Используй прежде всего раздел `Code investigation facts`.
Не включай сюда `processingUrl`, `GatewayLogger` и похожие стартовые настройки, если они явно не связаны с ценой, МРЦ, маркой, табаком или добавлением товара в чек.
Если в обращении есть окно подтверждения возраста и повторный скан КМ, обязательно проверь control-flow вокруг `processBarcode`, `processScannedMark`, `processScannedExciseForAdd`, а не только ценовые фильтры.

## Причинная цепочка
Пошагово свяжи сценарий с кодом: входное событие -> ветка UI/dialog -> передача марки/validatedMark -> расчет цены -> добавление позиции.
У каждого шага, где есть код, должна быть ссылка `file:line`.
Если цепочка обрывается, явно укажи место разрыва и что нужно проверить.

## Гипотезы
Список гипотез с уверенностью: высокая / средняя / низкая. У каждой гипотезы должны быть ссылки на факты из логов или `file:line`.

## Классификация
Выбери одно или несколько: дефект / настройка / данные / ожидаемое поведение / недостаточно данных.
Объясни почему.

## Что проверить дальше
Конкретные данные, настройки, SQL-запросы, ветки кода или сценарии воспроизведения, которые надо запросить.

## Черновик для разработки
Короткий текст, который можно передать разработчику: симптомы, конкретные места в коде, предполагаемая причина, проверка фикса.

Если evidence pack не содержит достаточно кода для проверки ошибки, так и напиши: "кодовой вывод не подтвержден", и перечисли, какие файлы/методы нужно открыть.

Evidence pack:

```markdown
{evidence}
```
"""


def compact_evidence(evidence_pack: str, max_chars: int) -> str:
    if len(evidence_pack) <= max_chars:
        return evidence_pack
    prioritized = prioritize_evidence_sections(evidence_pack)
    if prioritized and len(prioritized) < len(evidence_pack):
        if len(prioritized) <= max_chars:
            return prioritized
        evidence_pack = prioritized
    if max_chars < 2_000:
        return evidence_pack[:max_chars]
    head_chars = int(max_chars * 0.65)
    tail_chars = max_chars - head_chars
    omitted = len(evidence_pack) - head_chars - tail_chars
    return (
        evidence_pack[:head_chars].rstrip()
        + f"\n\n[... пропущено {omitted} символов evidence pack из-за лимита контекста ...]\n\n"
        + evidence_pack[-tail_chars:].lstrip()
    )


def prioritize_evidence_sections(evidence_pack: str) -> str:
    sections = split_markdown_sections(evidence_pack)
    if not sections:
        return evidence_pack

    selected: list[str] = []
    intro = sections.get("__intro__")
    if intro:
        selected.append(intro)
    for heading in PRIORITY_SECTION_HEADINGS:
        section = sections.get(heading)
        if section:
            selected.append(section)
    return "\n\n".join(section.strip() for section in selected if section.strip()).rstrip() + "\n"


def split_markdown_sections(markdown: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {"__intro__": []}
    current = "__intro__"
    for line in markdown.splitlines():
        if line.startswith("## "):
            current = line[3:].strip()
            sections.setdefault(current, []).append(line)
            continue
        sections.setdefault(current, []).append(line)
    return {heading: "\n".join(lines).rstrip() for heading, lines in sections.items() if "".join(lines).strip()}


def extract_ollama_content(payload: dict) -> str:
    message = payload.get("message")
    if isinstance(message, dict) and isinstance(message.get("content"), str):
        content = message["content"].strip()
        if content:
            return content
    response = payload.get("response")
    if isinstance(response, str) and response.strip():
        return response.strip()
    raise RuntimeError("LLM ответила без текстового содержимого.")


def render_answer(content: str, metadata: dict) -> str:
    lines = [
        "# LLM answer",
        "",
        f"- Model: `{metadata.get('model')}`",
        f"- Endpoint: `{metadata.get('endpoint')}`",
        f"- Created at: `{metadata.get('created_at')}`",
        f"- Prompt chars: `{metadata.get('prompt_chars')}`",
        f"- Response chars: `{metadata.get('response_chars')}`",
        "",
        content.rstrip(),
        "",
    ]
    return "\n".join(lines)


def is_local_llm_endpoint(endpoint: str) -> bool:
    parsed = urlparse(endpoint)
    if parsed.scheme not in {"http", "https"}:
        return False
    hostname = parsed.hostname or ""
    return hostname in {"localhost", "127.0.0.1", "::1"}
