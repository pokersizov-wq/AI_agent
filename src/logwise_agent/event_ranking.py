from __future__ import annotations

from .models import LogEvent


def event_relevance_score(event: LogEvent) -> int:
    score = 0
    if event.frames:
        score += 1000 + min(len(event.frames), 20) * 10
    if event.exception_type:
        score += 500
    if event.severity in {"FATAL", "CRITICAL"}:
        score += 200
    elif event.severity == "ERROR":
        score += 80
    elif event.severity in {"WARN", "WARNING"}:
        score += 20

    text = event.raw_text.lower()
    if "caused by:" in text:
        score += 100
    if "failed to init class" in text or "initplugin" in text:
        score += 150
    if "sqlstate" in text or "psqlexception" in text or "postgresql" in text:
        score += 100
    if event.exception_type and event.exception_type.endswith("InvocationTargetException"):
        score -= 220
    if "bean with name" in text and "initialized" in text:
        score -= 120
    if " info >>> " in text:
        score -= 60
    return score


def rank_events(events: tuple[LogEvent, ...]) -> tuple[LogEvent, ...]:
    return tuple(sorted(events, key=event_relevance_score, reverse=True))
