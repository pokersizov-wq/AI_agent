# Logwise Agent

Logwise Agent - локальный forensic-инструмент для технического разбора инцидентов. Он не скармливает LLM гигабайты логов, а сначала инструментально собирает короткий `evidence_pack.md`: окно по времени, ошибки, stack trace, correlation id, связанные строки кода и git-историю. После этого локальная LLM может вести расследование через встроенные инструменты поиска по коду и логам.

## Что уже умеет MVP

- Работает с одиночными логами, директориями логов, zip, tar, tar.gz и tgz.
- Вырезает окно вокруг timestamp и сохраняет `errors_near_timestamp.log`.
- Ищет ERROR/WARN/FATAL, Java stack trace, исключения и SQL/PostgreSQL-сигналы.
- Извлекает `requestId`, `traceId`, `checkId`, `cis`, `mark`, logger names и похожие идентификаторы.
- Собирает `correlated_events.log` по найденным id.
- Ищет сообщения, logger и имена классов в одном или нескольких репозиториях.
- Извлекает доменные термины из описания инцидента и строит `Code investigation facts` с подозрительными файлами, строками и расширенными фрагментами кода.
- Учитывает сценарные слова вроде `окно подтверждения возраста`, `скан КМ`, `другая пачка`: для таких кейсов ищет control-flow `processBarcode -> processScannedMark -> processScannedExciseForAdd`, а не только ценовые классы.
- Собирает `git log`, `git blame`, `git log -S` при наличии Git.
- Создает `evidence_pack.md` как стартовую карту расследования.
- Опционально запускает локальную Ollama в режиме расследования: LLM может запрашивать `search_code`, `open_code`, `find_callers`, `search_logs`, `open_log`.
- Сохраняет финальный ответ LLM, trace шагов, запросы к LLM и результаты инструментов.
- Проверяет финальный ответ quality gate: ловит пустой вывод, дубли, нерелевантные логовые факты и причины вида “ошибка в A или B” без механизма отказа.
- Если quality gate видит, что обязательная ветка не доказана, агент сам запускает targeted follow-up по коду, например `GoodsCiggyProcessor.processBarcode()` для сценария age dialog + повторный скан КМ.
- Если после repair-раундов quality gate все еще содержит error, финальный ответ считается заблокированным, а не успешным заключением.
- Работает без внешних зависимостей и без доступа к LLM.

## Быстрый запуск

Веб-интерфейс:

```powershell
python scripts/run_web.py
```

После запуска открой:

```text
http://127.0.0.1:8765
```

В форме нужно указать путь к логам, репозитории, описание проблемы и ожидаемое поведение. Сервис проверит, что пути существуют, timestamp распознается, а обязательные поля не заполнены мусорными значениями вроде `-`.

Если нужна финальная оценка от LLM, запусти локальную Ollama, скачай модель и включи чекбокс `Провести расследование через LLM и локальные инструменты` в форме:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup_llm.ps1 -Install -Pull
```

По умолчанию веб-интерфейс обращается только к локальному адресу:

```text
http://127.0.0.1:11434/api/chat
```

Проверить, видит ли проект локальную Ollama:

```powershell
python scripts/check_llm.py
```

Если команда `ollama` не распознана, значит Ollama не установлена или не попала в `PATH`. Официальный Windows-способ установки:

```powershell
irm https://ollama.com/install.ps1 | iex
```

CLI-режим:

```powershell
python scripts/incident_triage.py --logs examples/mark_sale.log --repos examples/demo_repo --out incidents --timestamp "2026-06-07 13:45:12"
```

В текущем Codex-окружении Python может быть доступен по встроенному пути:

```powershell
& "C:\Users\User\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe" scripts\run_web.py
```

или для CLI:

```powershell
& "C:\Users\User\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe" scripts\incident_triage.py --logs examples\mark_sale.log --repos examples\demo_repo --out incidents --timestamp "2026-06-07 13:45:12"
```

Если пакет не установлен, можно запускать из корня проекта так:

```powershell
$env:PYTHONPATH="src"
python -m logwise_agent triage --logs examples/mark_sale.log --repos examples/demo_repo --out incidents --timestamp "2026-06-07 13:45:12"
```

## Запуск на архиве инцидента

```powershell
$env:PYTHONPATH="src"
python -m logwise_agent triage `
  --logs "C:\path\to\logs-cash.tar.gz" `
  --repos "C:\path\to\service-repo" `
  --out "D:\incidents" `
  --timestamp "2026-06-07 13:45:12" `
  --description "Краткое описание проблемы" `
  --expected "Как должно было работать"
```

С LLM-расследованием:

```powershell
$env:PYTHONPATH="src"
python -m logwise_agent triage `
  --logs "C:\path\to\logs-cash.tar.gz" `
  --repos "C:\path\to\service-repo" `
  --out "D:\incidents" `
  --timestamp "2026-06-07 13:45:12" `
  --description "Краткое описание проблемы" `
  --expected "Как должно было работать" `
  --llm `
  --llm-model qwen3:8b
```

Агент создаст папку `<out>/<incident-id>/`:

- `context.md` - описание проблемы и ожидаемое поведение;
- `inputs/logs/` - извлеченные из архива лог-файлы;
- `errors_near_timestamp.log` - ошибки и stack trace около нужного момента;
- `correlated_events.log` - события, связанные через найденные id;
- `evidence_pack.md` - основной пакет фактов для LLM;
- `investigation_answer.md` - итоговое заключение локальной LLM, если LLM-режим включен;
- `investigation_trace.md` - цепочка раундов: что LLM решила проверить и какие инструменты вызвала;
- `investigation_quality_report.md` - автоматическая проверка качества ответа LLM, blocking-статус и recovery rules;
- `llm_answer.md` и `llm_prompt.md` - legacy one-shot режим, если запускать с `--llm-review-only`;
- `intermediate/domain_terms.json` - доменные поисковые термины, извлеченные из описания;
- `intermediate/code_investigations.json` - подозрительные места в коде с файлами, строками и контекстом;
- `intermediate/investigation_steps.json` - структурированные вызовы инструментов и результаты;
- `intermediate/investigation_round_*_request.json` - запросы каждого раунда к LLM;
- `intermediate/investigation_round_*_response.json` - сырые ответы LLM каждого раунда;
- `intermediate/investigation_repair_*_request.json` и `response.json` - попытка переписать ответ после quality gate;
- `intermediate/investigation_steps.json` также содержит `quality-followup-*`, если агент был вынужден доисследовать обязательную ветку перед repair-ответом;
- `intermediate/*.json` - остальные промежуточные данные для повторного анализа.

Реальные инциденты игнорируются Git, чтобы случайно не отправить чувствительные логи в GitHub.

## Как обновляться из GitHub

Обычный цикл после того, как изменения запушены в репозиторий:

```powershell
cd C:\Users\User\Documents\AI_agent.git
git pull origin main
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe scripts\run_web.py
```

Если веб-сервис уже запущен, останови его через `Ctrl+C`, сделай `git pull`, потом запусти снова.

## Целевой сценарий

1. Эксперт указывает архив логов, timestamp, описание проблемы, ожидаемое поведение и репозитории.
2. Инструменты режут логи и собирают улики.
3. Инструменты ищут связанные места в коде и git history.
4. Локальная LLM получает `evidence_pack.md` как стартовую карту и может сама запросить дополнительные поиски по логам и коду.
5. Агент выполняет только разрешенные локальные инструменты по указанным папкам и сохраняет trace.
6. Quality gate проверяет, что ответ содержит конкретный механизм отказа, а не список соседних методов.
7. Если в ответе не разобрана обязательная ветка, агент сам выполняет targeted follow-up и возвращает новые факты LLM.
8. LLM отделяет факты от гипотез и помогает понять: дефект, настройка, данные, регрессия или не хватает информации.

## Ближайшие вопросы к владельцу процесса

- Какие фреймворки Java встречаются чаще всего: Spring, Quarkus, Jakarta EE, Swing/desktop, собственный runtime?
- Какой формат timestamp и correlation id чаще всего встречается в логах кассы?
- Какие артефакты кроме логов обычно есть в обращении: request id, trace id, скриншоты, SQL, настройки, версия релиза?
- Где живет код для анализа: один монорепозиторий или много сервисных репозиториев?
- Нужно ли агенту создавать Jira-задачу/комментарий после анализа?

## Дорожная карта

- JSON-логи и более точная группировка по trace id/request id.
- Подключаемый локальный LLM-провайдер через Ollama/vLLM/llama.cpp.
- Правила под Java 8/21 и PostgreSQL: SQLSTATE, deadlock, constraint violations, connection pool, транзакции.
- Индексация репозитория с кэшем, чтобы ускорить повторные анализы.
- Интеграция с Jira/Confluence для автоматического оформления результата.
- Набор правил под конкретные технологии компании.
