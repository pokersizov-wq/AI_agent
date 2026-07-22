import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from logwise_agent.investigation_agent import InvestigationAgent, parse_json_response
from logwise_agent.llm_client import LlmChatResponse, LlmConfig
from logwise_agent.triage_models import TriageEvidence


class FakeLlmClient:
    def __init__(self, responses: list[str]) -> None:
        self.responses = list(responses)
        self.requests: list[list[dict[str, str]]] = []

    def chat(self, messages: list[dict[str, str]], config: LlmConfig, options: dict | None = None) -> LlmChatResponse:
        self.requests.append(list(messages))
        content = self.responses.pop(0)
        return LlmChatResponse(content=content, payload={"message": {"content": content}})


class InvestigationAgentTests(TestCase):
    def test_parse_json_response_accepts_fenced_json(self):
        parsed = parse_json_response(
            '```json\n{"tool_calls": [{"tool": "search_code", "args": {"query": "processBarcode"}}]}\n```'
        )

        self.assertEqual(parsed["tool_calls"][0]["tool"], "search_code")

    def test_runs_tool_driven_investigation_and_saves_trace(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            repo = root / "repo"
            log = root / "logs" / "cash.log"
            incident_dir = root / "incidents" / "SRTB-10878"
            code_file = repo / "src" / "GoodsCiggyProcessor.java"
            incident_dir.mkdir(parents=True)
            code_file.parent.mkdir(parents=True)
            log.parent.mkdir(parents=True)

            code_file.write_text(
                "\n".join(
                    [
                        "class GoodsCiggyProcessor {",
                        "  void processBarcode(String barcode) {",
                        "    if (isConfirmAgeDialogShowing()) {",
                        "      plugin.processScannedMark(barcode);",
                        "    }",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            log.write_text("2026-07-08 07:01:47 WARN age dialog scan\n", encoding="utf-8")
            evidence_pack = incident_dir / "evidence_pack.md"
            evidence_pack.write_text(
                "# Evidence pack\n\n## Incident context\nОкно подтверждения возраста и повторный скан КМ.\n",
                encoding="utf-8",
            )

            evidence = TriageEvidence(
                incident_dir=incident_dir,
                evidence_pack_path=evidence_pack,
                errors_path=incident_dir / "errors.log",
                correlated_path=incident_dir / "correlated.log",
                log_paths=(log,),
                time_window_lines=(),
                error_lines=(),
                correlated_lines=(),
                identifiers=(),
                domain_terms=(),
                code_hits=(),
                code_investigations=(),
                git_findings=(),
            )
            first_response = json.dumps(
                {
                    "thought": "Проверяю ветку скана при открытом age dialog.",
                    "tool_calls": [
                        {"tool": "search_code", "args": {"query": "processScannedMark", "max_results": 5}},
                        {"tool": "search_logs", "args": {"query": "age dialog", "max_results": 5}},
                    ],
                },
                ensure_ascii=False,
            )
            final_response = json.dumps({"final_answer": GOOD_INVESTIGATION_ANSWER}, ensure_ascii=False)
            llm_client = FakeLlmClient([first_response, final_response])

            run = InvestigationAgent(llm_client=llm_client).run(
                evidence=evidence,
                repo_paths=(repo,),
                config=LlmConfig(model="fake-model"),
            )

            self.assertTrue(run.answer_path.exists())
            self.assertTrue(run.trace_path.exists())
            self.assertTrue(run.steps_path.exists())
            self.assertTrue(run.quality_path.exists())
            self.assertTrue(run.quality.passed)
            self.assertFalse(run.quality.blocked)
            self.assertTrue((incident_dir / "intermediate" / "investigation_round_1_request.json").exists())
            self.assertTrue((incident_dir / "intermediate" / "investigation_round_1_response.json").exists())
            self.assertIn("processBarcode", run.answer_path.read_text(encoding="utf-8"))
            steps = json.loads(run.steps_path.read_text(encoding="utf-8"))
            self.assertEqual(steps[0]["tool_results"][0]["items"][0]["line"], 4)
            self.assertIn("age dialog scan", steps[0]["tool_results"][1]["items"][0]["excerpt"])
            self.assertEqual(len(llm_client.requests), 2)

    def test_quality_gate_forces_age_dialog_followup_before_repair(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            repo = root / "repo"
            incident_dir = root / "incidents" / "SRTB-10878"
            processor = repo / "src" / "GoodsCiggyProcessor.java"
            plugin = repo / "src" / "GoodsCiggyPlugin.java"
            incident_dir.mkdir(parents=True)
            processor.parent.mkdir(parents=True)
            processor.write_text(
                "\n".join(
                    [
                        "class GoodsCiggyProcessor {",
                        "  protected void processBarcode(String barcode) {",
                        "    if (isConfirmAgeDialogShowing()) {",
                        "      closeConfirmAgeDialogForm();",
                        "      plugin.processScannedMark(barcode);",
                        "    }",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            plugin.write_text(
                "\n".join(
                    [
                        "class GoodsCiggyPlugin {",
                        "  void processScannedExciseForAdd(MarkData validatedMark) {",
                        "    var matchedMrp = getProductController().getPriceFromExcise(product, validatedMark).orElse(null);",
                        "    getModel().setCiggyPrice(matchedMrp);",
                        "    addPosition();",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            evidence_pack = incident_dir / "evidence_pack.md"
            evidence_pack.write_text(
                "# Evidence pack\n\n## Incident context\nОкно подтверждения возраста открыто, кассир сканирует КМ с другой пачки.\n",
                encoding="utf-8",
            )
            evidence = TriageEvidence(
                incident_dir=incident_dir,
                evidence_pack_path=evidence_pack,
                errors_path=incident_dir / "errors.log",
                correlated_path=incident_dir / "correlated.log",
                log_paths=(),
                time_window_lines=(),
                error_lines=(),
                correlated_lines=(),
                identifiers=(),
                domain_terms=(),
                code_hits=(),
                code_investigations=(),
                git_findings=(),
            )
            bad_final = json.dumps({"final_answer": BAD_THIN_ANSWER}, ensure_ascii=False)
            llm_client = FakeLlmClient([bad_final, GOOD_INVESTIGATION_ANSWER])

            run = InvestigationAgent(llm_client=llm_client).run(
                evidence=evidence,
                repo_paths=(repo,),
                config=LlmConfig(model="fake-model"),
            )

            self.assertTrue(run.quality.passed)
            self.assertEqual(len(llm_client.requests), 2)
            steps = json.loads(run.steps_path.read_text(encoding="utf-8"))
            followup = next(step for step in steps if step["round"] == "quality-followup-1")
            followup_text = json.dumps(followup, ensure_ascii=False)
            self.assertIn("GoodsCiggyProcessor.java", followup_text)
            self.assertIn("processBarcode", followup_text)
            repair_messages = llm_client.requests[1]
            repair_text = "\n".join(message["content"] for message in repair_messages)
            self.assertIn("Quality gate не разрешил", repair_text)
            self.assertIn("GoodsCiggyProcessor", repair_text)

    def test_failed_quality_gate_blocks_final_answer_after_repairs(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            repo = root / "repo"
            incident_dir = root / "incidents" / "SRTB-10878"
            processor = repo / "src" / "GoodsCiggyProcessor.java"
            incident_dir.mkdir(parents=True)
            processor.parent.mkdir(parents=True)
            processor.write_text(
                "class GoodsCiggyProcessor { void processBarcode(String barcode) { plugin.processScannedMark(barcode); } }\n",
                encoding="utf-8",
            )
            evidence_pack = incident_dir / "evidence_pack.md"
            evidence_pack.write_text(
                "# Evidence pack\n\n## Incident context\nОкно подтверждения возраста открыто, кассир сканирует КМ.\n",
                encoding="utf-8",
            )
            evidence = TriageEvidence(
                incident_dir=incident_dir,
                evidence_pack_path=evidence_pack,
                errors_path=incident_dir / "errors.log",
                correlated_path=incident_dir / "correlated.log",
                log_paths=(),
                time_window_lines=(),
                error_lines=(),
                correlated_lines=(),
                identifiers=(),
                domain_terms=(),
                code_hits=(),
                code_investigations=(),
                git_findings=(),
            )
            bad_final = json.dumps({"final_answer": BAD_THIN_ANSWER}, ensure_ascii=False)
            llm_client = FakeLlmClient([bad_final, bad_final])

            run = InvestigationAgent(llm_client=llm_client).run(
                evidence=evidence,
                repo_paths=(repo,),
                config=LlmConfig(model="fake-model"),
                max_repair_rounds=1,
            )

            self.assertFalse(run.quality.passed)
            self.assertTrue(run.quality.blocked)
            answer = run.answer_path.read_text(encoding="utf-8")
            self.assertIn("# Investigation blocked by quality gate", answer)
            self.assertIn("Финальный ответ запрещен", answer)


GOOD_INVESTIGATION_ANSWER = """## Короткий вывод
Вероятнее всего проблема находится в обработке повторного скана КМ во время окна подтверждения возраста: flow должен пройти через `GoodsCiggyProcessor.processBarcode`, затем передать mark в `processScannedMark` и `processScannedExciseForAdd(validatedMark)`, но разрыв в этой цепочке может оставить цену из БД.
Уверенность: средняя.

## Факты из обращения
- Сценарий содержит окно подтверждения возраста и повторный скан КМ.

## Факты из логов
Прямого релевантного логового подтверждения по цене, МРЦ или age dialog в найденных строках нет.

## Факты из кода
- `file:C:/repo/src/GoodsCiggyProcessor.java:2` - `processBarcode` является входной точкой обработки barcode.
- `file:C:/repo/src/GoodsCiggyProcessor.java:4` - из age dialog flow вызывается `processScannedMark`.
- `file:C:/repo/src/GoodsCiggyPlugin.java:195` - цена должна быть рассчитана из `validatedMark`.

## Причинная цепочка
- Входное событие: повторный скан КМ попадает в `GoodsCiggyProcessor.processBarcode` (`file:C:/repo/src/GoodsCiggyProcessor.java:2`).
- UI/dialog branch: при открытом age dialog управление должно закрыть диалог и вызвать `processScannedMark` (`file:C:/repo/src/GoodsCiggyProcessor.java:4`).
- Передача barcode/MarkData/validatedMark: дальше нужно подтвердить переход в `processScannedExciseForAdd(validatedMark)`.
- Расчет цены: `getPriceFromExcise(..., validatedMark)` должен дать МРЦ и `setCiggyPrice` должен заменить первую цену.
- addPosition: позиция добавляется уже после установки `ciggyPrice`.

## Проверенные гипотезы
- `processBarcode` связан с повторным сканом КМ: подтверждена по коду.
- Потеря `validatedMark` между `processScannedMark` и `processScannedExciseForAdd`: не проверено, это главный разрыв для проверки.

## Наиболее вероятная причина
Наиболее вероятный механизм отказа: при повторном скане КМ во время окна подтверждения возраста поток либо не доходит до ветки `processScannedExciseForAdd(validatedMark)`, либо теряет `validatedMark`/`MarkData`; из-за этого `getPriceFromExcise` не получает МРЦ из марки, `setCiggyPrice` не заменяет первую цену, и `addPosition` добавляет товар с ценой из БД.

## Что запросить/проверить дальше
- Открыть реализацию `processScannedMark` и `processScannedExciseForAdd`.

## Черновик для разработки
Проверить Touch2 flow повторного скана КМ при открытом age dialog: `GoodsCiggyProcessor.processBarcode` -> `processScannedMark` -> `processScannedExciseForAdd(validatedMark)` -> `getPriceFromExcise` -> `setCiggyPrice` -> `addPosition`.
"""


BAD_THIN_ANSWER = """## Короткий вывод
Уверенность: высокая

## Факты из обращения
- Есть повторный скан КМ.

## Факты из логов
- `log:9370` - `CashConfigurationUpdateProcessor entering init()`
- `log:9371` - `ConfiguratorCashClient Current version`
- `log:9393` - `CashConfigurationUpdateChecker Waiting cdl`

## Факты из кода
- `file:C:/repo/src/GoodsCiggyPlugin.java:195` - `getPriceFromExcise`.

## Причинная цепочка
- Передача barcode/MarkData/validatedMark: вызов метода `processBarcode` в `GoodsCiggyPlugin`
- Расчет цены: `getPriceFromExcise`
- `addPosition`: вызов метода `addPosition` в `GoodsCiggyPlugin` (file:198)

## Проверенные гипотезы
- `getPriceFromExcise` нужно проверить.

## Наиболее вероятная причина
Ошибка в `getPriceFromExcise` или `addPosition`, которые не корректно рассчитывают цену товара.

## Что запросить/проверить дальше
- Проверить UI обновление цены.

## Черновик для разработки
Проверить `getPriceFromExcise` или `addPosition`.
"""
