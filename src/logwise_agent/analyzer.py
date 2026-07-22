from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from .code_search import CodeSearcher
from .event_ranking import rank_events
from .log_parser import LogParser
from .models import AnalysisResult, Hypothesis, InfoRequest, IncidentContext, LogArtifact, LogEvent
from .reporting import MarkdownReporter


class IncidentAnalyzer:
    def __init__(self, max_results: int = 12) -> None:
        self.max_results = max_results
        self.parser = LogParser()

    def analyze(self, log_path: Path, repo_path: Path) -> AnalysisResult:
        return self.analyze_many(
            log_paths=(log_path,),
            repo_path=repo_path,
            context=IncidentContext(source_path=log_path),
        )

    def analyze_many(
        self,
        log_paths: tuple[Path, ...],
        repo_path: Path,
        context: IncidentContext | None = None,
        artifacts: tuple[LogArtifact, ...] = (),
        incident_dir: Path | None = None,
    ) -> AnalysisResult:
        events = self._parse_logs(log_paths)
        references = CodeSearcher(repo_path, max_results=self.max_results).find_references(events)
        hypotheses = self._build_hypotheses(events, bool(references))
        info_requests = self._build_info_requests(events, bool(references), context)
        return AnalysisResult(
            log_path=log_paths[0] if log_paths else Path("."),
            repo_path=repo_path,
            events=events,
            references=references,
            hypotheses=hypotheses,
            log_paths=log_paths,
            context=context,
            artifacts=artifacts,
            info_requests=info_requests,
            incident_dir=incident_dir,
        )

    def analyze_to_markdown(self, log_path: Path, repo_path: Path) -> str:
        result = self.analyze(log_path, repo_path)
        return MarkdownReporter().render(result)

    def _parse_logs(self, log_paths: tuple[Path, ...]) -> tuple[LogEvent, ...]:
        events: list[LogEvent] = []
        for log_path in log_paths:
            try:
                log_text = log_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for event in self.parser.parse_text(log_text):
                events.append(replace(event, source=str(log_path)))
        return tuple(events)

    def _build_hypotheses(self, events: tuple[LogEvent, ...], has_code_references: bool) -> tuple[Hypothesis, ...]:
        if not events:
            return (
                Hypothesis(
                    title="В логе не найдено явных ошибок",
                    confidence="low",
                    rationale="Парсер не обнаружил ERROR/FATAL, исключений или stack trace.",
                    next_step="Проверить, не передан ли усеченный лог, и добавить trace id/request id.",
                ),
            )

        hypotheses: list[Hypothesis] = []
        primary = rank_events(events)[0]
        exception = (primary.exception_type or "").lower()
        message = (primary.message or "").lower()
        confidence = "high" if primary.frames and has_code_references else "medium" if primary.frames else "low"

        if any(token in exception for token in ("nullpointer", "attributeerror", "typeerror")):
            hypotheses.append(
                Hypothesis(
                    title="Вероятна проблема с отсутствующим или неожиданным значением",
                    confidence=confidence,
                    rationale="Тип ошибки указывает на обращение к значению, которое не соответствует ожидаемому контракту.",
                    next_step="Проверить входные данные, ветки обработки None/null и валидацию перед верхним frame stack trace.",
                )
            )

        if any(token in exception + message for token in ("failed to init class", "instantiationexception", "initplugin")):
            hypotheses.append(
                Hypothesis(
                    title="Вероятна проблема инициализации плагина или его зависимостей",
                    confidence=confidence,
                    rationale="В ошибке есть признаки падения при создании или запуске plugin-класса.",
                    next_step="Проверить конфигурацию плагина, наличие зависимых классов/JAR, настройки Spring context и причину в нижнем `Caused by`.",
                )
            )

        if any(token in exception + message for token in ("nosuchbeandefinition", "no qualifying bean")):
            hypotheses.append(
                Hypothesis(
                    title="Вероятно отсутствует Spring bean, модуль или настройка wiring",
                    confidence=confidence,
                    rationale="Spring не нашел bean нужного типа, что часто связано с отключенным модулем, профилем, bundle или ошибкой конфигурации.",
                    next_step="Проверить активные модули, Spring profiles, bundle lifecycle и условия создания bean в релизе.",
                )
            )

        if any(token in exception + message for token in ("numberformatexception", "for input string")):
            hypotheses.append(
                Hypothesis(
                    title="Вероятна некорректная числовая настройка или пустое значение",
                    confidence=confidence,
                    rationale="Ошибка указывает на попытку преобразовать строку в число, но значение не соответствует ожидаемому формату.",
                    next_step="Найти параметр из верхнего application frame, сверить настройки кассы/плагина и проверить пустые значения.",
                )
            )

        if any(token in exception + message for token in ("timeout", "connection", "socket", "unavailable")):
            hypotheses.append(
                Hypothesis(
                    title="Вероятна проблема внешней зависимости или сети",
                    confidence=confidence,
                    rationale="В ошибке есть признаки таймаута, недоступности или сетевого соединения.",
                    next_step="Проверить настройки endpoint, сетевую доступность, ретраи и состояние зависимого сервиса за период ошибки.",
                )
            )

        if any(token in exception + message for token in ("constraint", "duplicate", "integrity", "foreign key")):
            hypotheses.append(
                Hypothesis(
                    title="Вероятен конфликт данных или ограничений БД",
                    confidence=confidence,
                    rationale="Сообщение похоже на нарушение уникальности, внешнего ключа или другого ограничения данных.",
                    next_step="Проверить payload, миграции, справочники и фактические записи в БД по идентификаторам из обращения.",
                )
            )

        if any(token in exception + message for token in ("psqlexception", "postgresql", "sqlstate", "database", "deadlock")):
            hypotheses.append(
                Hypothesis(
                    title="Вероятна проблема PostgreSQL, SQL-запроса или состояния данных",
                    confidence=confidence,
                    rationale="В ошибке есть признаки сбоя на уровне БД, SQLSTATE, драйвера PostgreSQL или конкурентного доступа.",
                    next_step="Сохранить SQLSTATE, запрос, параметры, схему таблиц и проверить состояние данных на момент ошибки.",
                )
            )

        if any(token in exception + message for token in ("permission", "unauthorized", "forbidden", "access denied")):
            hypotheses.append(
                Hypothesis(
                    title="Вероятна проблема прав доступа или настройки роли",
                    confidence=confidence,
                    rationale="В ошибке есть признаки запрета доступа или недостаточных полномочий.",
                    next_step="Проверить пользователя, роль, tenant/project scope и актуальность настроек авторизации.",
                )
            )

        if any(token in exception + message for token in ("filenotfound", "no such file", "path", "directory")):
            hypotheses.append(
                Hypothesis(
                    title="Вероятна проблема пути, файла или конфигурации окружения",
                    confidence=confidence,
                    rationale="Ошибка указывает на отсутствующий файл, директорию или некорректный путь.",
                    next_step="Сверить конфигурацию окружения, volume/path mapping, права на файл и наличие ресурса в релизе.",
                )
            )

        if any(token in exception for token in ("indexerror", "arrayindexoutofbounds")):
            hypotheses.append(
                Hypothesis(
                    title="Вероятна ошибка обработки пустой или короткой коллекции",
                    confidence=confidence,
                    rationale="Тип ошибки связан с обращением к индексу вне допустимого диапазона.",
                    next_step="Проверить размер коллекции перед обращением к индексу и входные данные, которые могли дать пустой результат.",
                )
            )

        if hypotheses:
            return tuple(hypotheses)

        return (
            Hypothesis(
                title="Ошибка требует проверки верхнего stack frame и входных данных",
                confidence=confidence,
                rationale="Найдено событие ошибки, но тип не попал в базовые правила классификации.",
                next_step="Начать с первого frame приложения, затем сверить payload, настройки и релизную версию.",
            ),
        )

    def _build_info_requests(
        self,
        events: tuple[LogEvent, ...],
        has_code_references: bool,
        context: IncidentContext | None,
    ) -> tuple[InfoRequest, ...]:
        requests: list[InfoRequest] = []

        if context is None or not context.description:
            requests.append(
                InfoRequest(
                    question="Нужно краткое описание проблемы: что делал пользователь/система и что пошло не так?",
                    reason="Без бизнес-контекста сложно отличить дефект от ожидаемого поведения или настройки.",
                )
            )

        if context is None or not context.expected_behavior:
            requests.append(
                InfoRequest(
                    question="Какое поведение считается ожидаемым для этого сценария?",
                    reason="Ожидаемое поведение нужно, чтобы классифицировать обращение: баг, настройка, данные или штатная логика.",
                )
            )

        if not events:
            requests.append(
                InfoRequest(
                    question="Нужен полный лог за период ошибки или request id/trace id.",
                    reason="В переданных файлах не найдено явных ERROR/FATAL, исключений или stack trace.",
                )
            )
            return tuple(requests)

        if not has_code_references:
            requests.append(
                InfoRequest(
                    question="Нужна версия приложения, ветка/тег релиза и репозиторий соответствующего сервиса.",
                    reason="Ошибки найдены, но связать stack trace с кодом не удалось.",
                )
            )

        combined = "\n".join(
            " ".join(filter(None, (event.exception_type, event.message, event.raw_text[:500]))) for event in events[:25]
        ).lower()
        if any(token in combined for token in ("psqlexception", "postgresql", "sqlstate", "deadlock", "constraint")):
            requests.append(
                InfoRequest(
                    question="Нужны SQLSTATE, параметры запроса, релевантные строки таблиц и миграции/настройки БД для этого релиза.",
                    reason="Есть признаки ошибки PostgreSQL или конфликта данных, без состояния БД гипотеза останется непроверенной.",
                )
            )

        return tuple(requests)
