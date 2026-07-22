from unittest import TestCase

from logwise_agent.answer_quality import evaluate_investigation_answer, render_quality_report


class AnswerQualityTests(TestCase):
    def test_rejects_thin_method_list_root_cause_for_age_dialog_scan(self):
        answer = """## Короткий вывод
Уверенность: высокая

## Факты из логов
- `log:9370` - `CashConfigurationUpdateProcessor entering init()`
- `log:9371` - `ConfiguratorCashClient Current version`
- `log:9393` - `CashConfigurationUpdateChecker Waiting cdl`

## Факты из кода
- `file:C:/repo/GoodsCiggyPlugin.java:195` - getPriceFromExcise.
- `file:C:/repo/GoodsCiggyPlugin.java:195` - getPriceFromExcise.

## Причинная цепочка
- Передача barcode/MarkData/validatedMark: вызов метода `processBarcode` в `GoodsCiggyPlugin`
- `addPosition`: вызов метода `addPosition` в `GoodsCiggyPlugin` (file:198)

## Наиболее вероятная причина
Ошибка в `getPriceFromExcise` или `addPosition`, которые не корректно рассчитывают цену товара.
"""

        report = evaluate_investigation_answer(
            answer,
            evidence_pack="Окно подтверждения возраста открыто. Кассир сканирует КМ с другой пачки.",
        )

        self.assertFalse(report.passed)
        codes = {issue.code for issue in report.issues}
        self.assertIn("empty_or_thin_summary", codes)
        self.assertIn("root_cause_is_method_list", codes)
        self.assertIn("wrong_process_barcode_owner", codes)
        self.assertIn("incomplete_file_line", codes)
        self.assertIn("irrelevant_log_facts", codes)

    def test_accepts_specific_failure_mechanism(self):
        answer = """## Короткий вывод
Вероятная причина в обработке повторного скана КМ во время окна подтверждения возраста: после закрытия dialog flow может не дойти до `processScannedExciseForAdd(validatedMark)`, поэтому цена остается первой ценой из БД, а не МРЦ из марки.
Уверенность: средняя.

## Факты из обращения
- Есть age dialog и повторный скан КМ.

## Факты из логов
Прямого релевантного логового подтверждения по цене или age dialog нет.

## Факты из кода
- `file:C:/repo/GoodsCiggyProcessor.java:75` - `processBarcode` обрабатывает скан.
- `file:C:/repo/GoodsCiggyProcessor.java:78` - вызывается `processScannedMark`.
- `file:C:/repo/GoodsCiggyPlugin.java:195` - цена рассчитывается из `validatedMark`.

## Причинная цепочка
- Входное событие -> `GoodsCiggyProcessor.processBarcode` (`file:C:/repo/GoodsCiggyProcessor.java:75`).
- UI/dialog branch -> закрытие age dialog и `processScannedMark` (`file:C:/repo/GoodsCiggyProcessor.java:78`).
- Передача `validatedMark` -> нужно проверить `processScannedExciseForAdd(validatedMark)`.
- Расчет цены -> `getPriceFromExcise(..., validatedMark)` (`file:C:/repo/GoodsCiggyPlugin.java:195`).
- addPosition -> после `setCiggyPrice`.

## Проверенные гипотезы
- Flow age dialog найден: подтверждена.

## Наиболее вероятная причина
Наиболее вероятный механизм отказа: при повторном скане КМ во время окна подтверждения возраста поток либо не доходит до `processScannedExciseForAdd(validatedMark)`, либо теряет `validatedMark`/`MarkData`; поэтому `getPriceFromExcise` не получает МРЦ, `setCiggyPrice` не заменяет первую цену, и позиция добавляется с ценой из БД.

## Что запросить/проверить дальше
- Реализацию `processScannedMark` и `processScannedExciseForAdd`.

## Черновик для разработки
Проверить передачу `validatedMark` в Touch2 flow.
"""

        report = evaluate_investigation_answer(
            answer,
            evidence_pack="Окно подтверждения возраста открыто. Кассир сканирует КМ с другой пачки.",
        )

        self.assertTrue(report.passed)

    def test_rejects_sco_flow_as_primary_chain_for_touch2_age_dialog(self):
        answer = """## Короткий вывод
Вероятная причина в обработке повторного скана КМ во время окна подтверждения возраста: цена остается первой ценой из БД, потому что validatedMark теряется до расчета МРЦ.
Уверенность: средняя.

## Факты из обращения
- Есть age dialog и повторный скан КМ.

## Факты из логов
Прямого релевантного логового подтверждения нет.

## Факты из кода
- `file:C:/repo/GoodsCiggyProcessor.java:75` - `processBarcode` обрабатывает скан.
- `file:C:/repo/GoodsCiggyProcessor.java:78` - вызывается `processScannedMark`.
- `file:C:/repo/GoodsCiggyPlugin.java:195` - цена рассчитывается из `validatedMark`.

## Причинная цепочка
- Входное событие -> `GoodsCiggyProcessor.processBarcode` (`file:C:/repo/GoodsCiggyProcessor.java:75`).
- Основная ветка дальше идет через `CiggyMarkOperationService` в SCO.
- Передача `validatedMark` -> нужно проверить `processScannedExciseForAdd(validatedMark)`.
- Расчет цены -> `getPriceFromExcise(..., validatedMark)` (`file:C:/repo/GoodsCiggyPlugin.java:195`).

## Проверенные гипотезы
- Flow age dialog найден: подтверждена.

## Наиболее вероятная причина
Наиболее вероятный механизм отказа: при повторном скане КМ во время окна подтверждения возраста поток либо не доходит до `processScannedExciseForAdd(validatedMark)`, либо теряет `validatedMark`/`MarkData`; поэтому `getPriceFromExcise` не получает МРЦ, `setCiggyPrice` не заменяет первую цену, и позиция добавляется с ценой из БД.

## Что запросить/проверить дальше
- Реализацию Touch2 flow.

## Черновик для разработки
Проверить SCO `CiggyMarkOperationService`.
"""

        report = evaluate_investigation_answer(
            answer,
            evidence_pack="Окно подтверждения возраста открыто. Кассир сканирует КМ с другой пачки.",
        )

        self.assertFalse(report.passed)
        self.assertTrue(report.blocked)
        self.assertIn("wrong_flow_family", {issue.code for issue in report.issues})
        report_text = render_quality_report(report)
        self.assertIn("Blocking: `true`", report_text)
        self.assertIn("Финальный ответ запрещен", report_text)
        self.assertIn("GoodsCiggyProcessor.processBarcode", report_text)
        self.assertIn("GoodsCiggyPlugin.processScannedExciseForAdd", report_text)
