# Logwise Agent

Logwise Agent - локальный forensic-инструмент для технического разбора инцидентов. Он не скармливает LLM гигабайты логов, а сначала инструментально собирает короткий `evidence_pack.md`: окно по времени, ошибки, stack trace, correlation id, связанные строки кода и git-историю. Уже этот пакет можно отдавать локальной модели.

## Что уже умеет MVP

- Работает с одиночными логами, директориями логов, zip, tar, tar.gz и tgz.
- Вырезает окно вокруг timestamp и сохраняет `errors_near_timestamp.log`.
- Ищет ERROR/WARN/FATAL, Java stack trace, исключения и SQL/PostgreSQL-сигналы.
- Извлекает `requestId`, `traceId`, `checkId`, `cis`, `mark`, logger names и похожие идентификаторы.
- Собирает `correlated_events.log` по найденным id.
- Ищет сообщения, logger и имена классов в одном или нескольких репозиториях.
- Собирает `git log`, `git blame`, `git log -S` при наличии Git.
- Создает `evidence_pack.md` как стандартный вход для локальной LLM.
- Работает без внешних зависимостей и без доступа к LLM.

## Быстрый запуск

```powershell
python scripts/incident_triage.py --logs examples/mark_sale.log --repos examples/demo_repo --out incidents --timestamp "2026-06-07 13:45:12"
```

В текущем Codex-окружении Python может быть доступен по встроенному пути:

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

Агент создаст папку `<out>/<incident-id>/`:

- `context.md` - описание проблемы и ожидаемое поведение;
- `inputs/logs/` - извлеченные из архива лог-файлы;
- `errors_near_timestamp.log` - ошибки и stack trace около нужного момента;
- `correlated_events.log` - события, связанные через найденные id;
- `evidence_pack.md` - основной пакет фактов для LLM;
- `intermediate/*.json` - промежуточные данные для повторного анализа.

Реальные инциденты игнорируются Git, чтобы случайно не отправить чувствительные логи в GitHub.

## Целевой сценарий

1. Эксперт указывает архив логов, timestamp, описание проблемы, ожидаемое поведение и репозитории.
2. Инструменты режут логи и собирают улики.
3. Инструменты ищут связанные места в коде и git history.
4. Локальная LLM получает только `evidence_pack.md`.
5. LLM отделяет факты от гипотез и помогает понять: дефект, настройка, данные, регрессия или не хватает информации.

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
