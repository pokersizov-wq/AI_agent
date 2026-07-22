# Git update workflow

Эта схема нужна, чтобы локальная копия проекта обновлялась из GitHub, а не через ручное копирование файлов.

## Первый запуск из GitHub

```powershell
cd C:\Users\User\Documents
git clone https://github.com/pokersizov-wq/AI_agent.git
cd AI_agent
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -U pip
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe scripts\run_web.py
```

## Обновление уже скачанного проекта

```powershell
cd C:\Users\User\Documents\AI_agent.git
git pull origin main
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe scripts\run_web.py
```

Если веб-сервис уже запущен, сначала останови его через `Ctrl+C`, потом выполняй `git pull`.

## Проверка состояния

```powershell
git status
```

Если выводит `nothing to commit, working tree clean`, локальная папка не содержит незакоммиченных изменений.
