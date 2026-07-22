from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


SCENARIO_TERMS = (
    "окно подтверждения возраста",
    "подтверждения возраста",
    "age dialog",
    "confirm age",
)
MARK_SCAN_TERMS = ("км", "код маркировки", "марки", "mark", "barcode")
MECHANISM_TERMS = (
    "validatedmark",
    "markdata",
    "не доходит",
    "не переда",
    "теря",
    "обход",
    "ветк",
    "разрыв",
    "null",
    "не вызыва",
    "перезапис",
    "с первой ценой",
    "из бд",
    "мрц",
    "mrp",
)
RELEVANT_LOG_TERMS = (
    "mark",
    "мар",
    "км",
    "barcode",
    "ciggy",
    "таб",
    "мрц",
    "mrp",
    "price",
    "цена",
    "age",
    "возраст",
    "excise",
    "validation",
)
STARTUP_LOG_TERMS = (
    "CashConfigurationUpdateProcessor",
    "ConfiguratorCashClient",
    "CashConfigurationUpdateChecker",
    "CardsFilesReader",
    "postConstruct",
    "starting initialization",
)
NON_PRIMARY_FLOW_TERMS = (
    "CiggyMarkOperationService",
    "SelfCheckout",
    "self-checkout",
    "self checkout",
    "SCO",
)


@dataclass(frozen=True)
class QualityIssue:
    code: str
    severity: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "severity": self.severity, "message": self.message}


@dataclass(frozen=True)
class AnswerQualityReport:
    passed: bool
    issues: tuple[QualityIssue, ...]

    @property
    def blocked(self) -> bool:
        return any(issue.severity == "error" for issue in self.issues)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "blocked": self.blocked,
            "issues": [issue.to_dict() for issue in self.issues],
            "recoveryRules": recovery_rules_for_issues(self.issues),
        }


def evaluate_investigation_answer(
    answer: str,
    steps: tuple[dict[str, Any], ...] | list[dict[str, Any]] = (),
    evidence_pack: str = "",
) -> AnswerQualityReport:
    issues: list[QualityIssue] = []
    answer_lower = answer.lower()
    scenario_requires_age_flow = has_age_dialog_mark_scan(evidence_pack + "\n" + answer)

    short_summary = strip_confidence(extract_section(answer, "Короткий вывод"))
    if len(short_summary) < 80:
        issues.append(
            QualityIssue(
                "empty_or_thin_summary",
                "error",
                "Раздел `Короткий вывод` пустой или слишком тонкий: нужна 1-3 фразы с конкретным механизмом отказа.",
            )
        )

    code_locations = extract_code_locations(extract_section(answer, "Факты из кода"))
    repeated_locations = sorted(location for location in set(code_locations) if code_locations.count(location) > 1)
    if repeated_locations:
        issues.append(
            QualityIssue(
                "duplicated_code_facts",
                "warning",
                "В `Фактах из кода` повторяются одни и те же ссылки: " + ", ".join(repeated_locations[:5]),
            )
        )

    if re.search(r"\bfile:\d+\b", answer):
        issues.append(
            QualityIssue(
                "incomplete_file_line",
                "error",
                "Найдена ссылка вида `file:198`; нужен полный путь или хотя бы имя файла со строкой.",
            )
        )

    if scenario_requires_age_flow:
        if "GoodsCiggyProcessor" not in answer or "processBarcode" not in answer:
            issues.append(
                QualityIssue(
                    "missing_age_dialog_entry_point",
                    "error",
                    "Для сценария со сканом КМ во время окна возраста нужно явно разобрать `GoodsCiggyProcessor.processBarcode()`.",
                )
            )
        if "processScannedMark" not in answer:
            issues.append(
                QualityIssue(
                    "missing_process_scanned_mark",
                    "error",
                    "Для этого сценария нужно показать переход из `processBarcode` в `processScannedMark`.",
                )
            )
        if "processScannedExciseForAdd" not in answer:
            issues.append(
                QualityIssue(
                    "missing_process_scanned_excise_for_add",
                    "warning",
                    "Нужно проверить или явно запросить ветку `processScannedExciseForAdd(validatedMark)`.",
                )
            )

    wrong_process_barcode_lines = [
        line.strip()
        for line in answer.splitlines()
        if "processBarcode" in line and "GoodsCiggyPlugin" in line and "GoodsCiggyProcessor" not in line
    ]
    if wrong_process_barcode_lines:
        issues.append(
            QualityIssue(
                "wrong_process_barcode_owner",
                "error",
                "`processBarcode` приписан `GoodsCiggyPlugin`; для Touch2 flow это должен быть `GoodsCiggyProcessor`.",
            )
        )

    primary_flow_sections = "\n".join(
        (
            extract_section(answer, "Причинная цепочка"),
            extract_section(answer, "Наиболее вероятная причина"),
            extract_section(answer, "Черновик для разработки"),
        )
    )
    if scenario_requires_age_flow and cites_non_primary_flow(primary_flow_sections):
        issues.append(
            QualityIssue(
                "wrong_flow_family",
                "error",
                "Основная цепочка ушла в SCO/self-checkout flow. Для сценария Touch2/POS-Lenta с age dialog нужно строить цепочку через `GoodsCiggyProcessor` и `GoodsCiggyPlugin`, если нет прямого доказательства SCO.",
            )
        )

    root_cause = extract_section(answer, "Наиболее вероятная причина")
    root_cause_lower = root_cause.lower()
    if len(root_cause.strip()) < 120:
        issues.append(
            QualityIssue(
                "thin_root_cause",
                "error",
                "`Наиболее вероятная причина` слишком общая: нужен конкретный разрыв цепочки и эффект на цену.",
            )
        )
    if looks_like_method_list(root_cause):
        issues.append(
            QualityIssue(
                "root_cause_is_method_list",
                "error",
                "Причина выглядит как список соседних методов. Нужно описать механизм: где теряется/не передается `validatedMark` или обходится нужная ветка.",
            )
        )
    if scenario_requires_age_flow and not any(term in root_cause_lower for term in MECHANISM_TERMS):
        issues.append(
            QualityIssue(
                "missing_failure_mechanism",
                "error",
                "Причина не объясняет механизм отказа: потеря `validatedMark`, обход `processScannedExciseForAdd`, null/перезапись цены и т.п.",
            )
        )

    log_facts = extract_section(answer, "Факты из логов")
    if cites_startup_logs_as_facts(log_facts):
        issues.append(
            QualityIssue(
                "irrelevant_log_facts",
                "warning",
                "В `Фактах из логов` приведены startup/configuration строки без связи с ценой, маркой или age dialog. Лучше написать, что прямого логового подтверждения нет.",
            )
        )

    if "уверенность: высокая" in answer_lower and ("не проверено" in root_cause_lower or "не доказ" in root_cause_lower):
        issues.append(
            QualityIssue(
                "unsupported_high_confidence",
                "warning",
                "Высокая уверенность конфликтует с непроверенной или недоказанной причиной.",
            )
        )

    return AnswerQualityReport(passed=not any(issue.severity == "error" for issue in issues), issues=tuple(issues))


def has_age_dialog_mark_scan(text: str) -> bool:
    lower = text.lower()
    return any(term in lower for term in SCENARIO_TERMS) and any(term in lower for term in MARK_SCAN_TERMS)


def extract_section(markdown: str, heading: str) -> str:
    pattern = re.compile(rf"^##\s+{re.escape(heading)}\s*$", re.IGNORECASE | re.MULTILINE)
    match = pattern.search(markdown)
    if not match:
        return ""
    next_match = re.search(r"^##\s+", markdown[match.end() :], re.MULTILINE)
    end = match.end() + next_match.start() if next_match else len(markdown)
    return markdown[match.end() : end].strip()


def strip_confidence(section: str) -> str:
    lines = [
        line
        for line in section.splitlines()
        if not re.match(r"^\s*[-*]?\s*уверенность\s*:", line.strip(), re.IGNORECASE)
    ]
    return "\n".join(lines).strip()


def extract_code_locations(section: str) -> list[str]:
    locations = re.findall(r"(?:file:)?(?:[A-Za-z]:[/\\][^\s`)]+|[\w./\\-]+?\.(?:java|kt|py|js|ts)):\d+", section)
    normalized: list[str] = []
    for location in locations:
        normalized.append(location.replace("\\", "/").removeprefix("file:"))
    return normalized


def looks_like_method_list(root_cause: str) -> bool:
    lower = root_cause.lower()
    method_names = re.findall(r"`?([A-Za-z_][A-Za-z0-9_]{2,})`?\s*(?:\(|,| или| и|$)", root_cause)
    has_method_choice = " или " in lower and len(set(method_names)) >= 2
    vague_error_in_methods = bool(re.search(r"ошибк[аи]?\s+в\s+`?[A-Za-z_][A-Za-z0-9_]+`?", lower))
    has_mechanism = any(term in lower for term in MECHANISM_TERMS)
    return (has_method_choice or vague_error_in_methods) and not has_mechanism


def cites_startup_logs_as_facts(log_facts: str) -> bool:
    if not log_facts.strip():
        return False
    lower = log_facts.lower()
    if "нет" in lower and ("подтвержд" in lower or "релевант" in lower or "прям" in lower):
        return False
    startup_count = sum(1 for term in STARTUP_LOG_TERMS if term.lower() in lower)
    relevant_count = sum(1 for term in RELEVANT_LOG_TERMS if term.lower() in lower)
    return startup_count >= 2 and relevant_count < 2


def cites_non_primary_flow(text: str) -> bool:
    lower = text.lower()
    if "не основн" in lower or "not primary" in lower:
        return False
    return any(term.lower() in lower for term in NON_PRIMARY_FLOW_TERMS)


def render_quality_report(report: AnswerQualityReport) -> str:
    lines = [
        "# Investigation quality report",
        "",
        f"- Passed: `{str(report.passed).lower()}`",
        f"- Blocking: `{str(report.blocked).lower()}`",
        "",
    ]
    if not report.issues:
        lines.append("No quality issues detected.")
    else:
        recovery_rules = recovery_rules_for_issues(report.issues)
        if recovery_rules:
            lines.append("## Recovery Rules")
            lines.append("")
            for rule in recovery_rules:
                lines.append(f"- {rule}")
            lines.append("")
        lines.append("## Issues")
        lines.append("")
        for issue in report.issues:
            lines.append(f"- `{issue.severity}` `{issue.code}`: {issue.message}")
    return "\n".join(lines).rstrip() + "\n"


def recovery_rules_for_issues(issues: tuple[QualityIssue, ...]) -> list[str]:
    codes = {issue.code for issue in issues}
    rules: list[str] = []
    if "wrong_flow_family" in codes:
        rules.append(
            "Финальный ответ запрещен: заново построй причинную цепочку от `GoodsCiggyProcessor.processBarcode()` "
            "до `GoodsCiggyPlugin.processScannedExciseForAdd(validatedMark)` и явно объясни, где может потеряться `validatedMark`."
        )
    if codes & {"missing_age_dialog_entry_point", "wrong_process_barcode_owner"}:
        rules.append(
            "Перед финалом обязательно открой/используй `GoodsCiggyProcessor.processBarcode()` как входную точку Touch2/POS-Lenta age dialog flow."
        )
    if codes & {"missing_process_scanned_mark", "missing_process_scanned_excise_for_add"}:
        rules.append(
            "Дострой переход `processScannedMark(barcode)` -> `processScannedExciseForAdd(validatedMark)` или явно укажи, что этот переход не доказан."
        )
    if codes & {"root_cause_is_method_list", "thin_root_cause", "missing_failure_mechanism"}:
        rules.append(
            "Замени причину вида “ошибка в A или B” на механизм отказа: потеря/непередача `validatedMark`, обход нужной ветки или незапуск `setCiggyPrice(matchedMrp)`."
        )
    if "irrelevant_log_facts" in codes:
        rules.append(
            "Не используй startup/configuration строки как факты инцидента; если релевантных логов нет, так и напиши."
        )
    return rules


def build_quality_repair_prompt(report: AnswerQualityReport, answer: str) -> str:
    issues = "\n".join(f"- {issue.severity} / {issue.code}: {issue.message}" for issue in report.issues)
    recovery_rules = "\n".join(f"- {rule}" for rule in recovery_rules_for_issues(report.issues))
    return f"""Текущий финальный ответ не проходит quality gate.

Проблемы:
{issues}

Blocking recovery rules:
{recovery_rules or "- Нет дополнительных правил восстановления."}

Перепиши финальное заключение. Требования:
- В `Коротком выводе` обязательно напиши сам вывод, а не только уверенность.
- Не называй startup/configuration строки фактами инцидента, если они не связаны с маркой, ценой, МРЦ или age dialog.
- Не дублируй одинаковые `file:line`.
- Для сценария со сканом КМ во время окна возраста проверь и явно свяжи: `GoodsCiggyProcessor.processBarcode()` -> `processScannedMark` -> `processScannedExciseForAdd(validatedMark)` -> `getPriceFromExcise` -> `setCiggyPrice` -> `addPosition`.
- Если точное место разрыва не доказано, так и напиши, но сформулируй наиболее вероятный механизм, например: поток не доходит до ветки `processScannedExciseForAdd(validatedMark)` или теряет `validatedMark`, поэтому `ciggyPrice` остается первой ценой из БД.
- `Наиболее вероятная причина` не может быть списком методов вида “ошибка в A или B”. Нужен конкретный механизм отказа и что проверить.
- Не уходи в SCO/self-checkout и “обновление цены в UI”, если сценарий из обращения идет через Touch2/POS-Lenta age dialog и добавление позиции в чек.

Верни только исправленный markdown-ответ, без JSON.

Текущий плохой ответ:

```markdown
{answer}
```
"""
