# Push to GitHub

В текущем окружении не найден `git.exe` и GitHub CLI. Поэтому для push нужно одно из двух.

## Вариант A: Git for Windows

1. Установить Git for Windows.
2. Открыть новый терминал, чтобы обновился `PATH`.
3. Из корня проекта выполнить:

```powershell
git init
git branch -M main
git remote add origin https://github.com/pokersizov-wq/AI_agent.git
git add .
git commit -m "Initial MVP"
git push -u origin main
```

Если GitHub попросит логин и пароль, вместо пароля нужен Personal Access Token с правом `contents:write` для репозитория.

## Вариант B: Personal Access Token без Git

Можно отправить первый MVP через GitHub REST API. Для этого нужен Personal Access Token с правом `contents:write`.

```powershell
$env:GITHUB_TOKEN="ghp_..."
$env:PYTHONPATH="src"
& "C:\Users\User\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe" scripts\push_to_github_api.py --repo pokersizov-wq/AI_agent --branch main --message "Initial MVP"
```

Перед реальным push можно посмотреть, какие файлы уйдут:

```powershell
& "C:\Users\User\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe" scripts\push_to_github_api.py --dry-run
```

Для нормальной ежедневной разработки лучше все равно использовать Git. API-подход нужен как запасной вариант, если установка Git невозможна.

## Что коммитить

Коммитим код, документацию, тесты и примеры. Реальные папки `incidents/<incident-id>/` не коммитим, потому что там могут быть чувствительные логи.
