# Incident workflow

Агент должен работать не только как генератор финального вывода, но и как журнал расследования. Для каждого обращения он создает отдельную папку инцидента.

## Структура папки

```text
incidents/<incident-id>/
  context.md
  requests.md
  evidence_pack.md
  errors_near_timestamp.log
  correlated_events.log
  manifest.json
  inputs/
    logs/
      ...
  intermediate/
    log_inventory.json
    events.json
    code_references.json
    hypotheses.json
    info_requests.json
```

## Что хранится

- `context.md` - описание проблемы, ожидаемое поведение и исходный путь входного артефакта.
- `inputs/logs/` - извлеченные из архива лог-файлы, которые реально попали в анализ.
- `intermediate/log_inventory.json` - список извлеченных файлов, размеры и количество признаков ошибок.
- `intermediate/events.json` - все найденные события ошибок и stack trace.
- `intermediate/code_references.json` - найденные связи с кодом.
- `errors_near_timestamp.log` - короткая вырезка ошибок и stack trace.
- `correlated_events.log` - строки, связанные через найденные id.
- `evidence_pack.md` - главный пакет фактов для локальной LLM.
- `requests.md` - вопросы, которые агент задал бы для продолжения разбора.

## Почему папки инцидентов игнорируются Git

Реальные логи могут содержать персональные данные, коммерческую информацию, токены, адреса, внутренние IP и детали инфраструктуры. Поэтому `incidents/*` добавлен в `.gitignore`, а в репозитории хранится только пустой маркер `incidents/.gitkeep`.

Если понадобится версионировать обезличенные учебные инциденты, их лучше складывать в отдельную папку `examples/`.
