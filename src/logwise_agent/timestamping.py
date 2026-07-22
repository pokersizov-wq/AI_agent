from __future__ import annotations

import re
from datetime import datetime


TIMESTAMP_PATTERN = re.compile(
    r"(?P<timestamp>"
    r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|"
    r"\d{2}\.\d{2}\s+\d{2}:\d{2}:\d{2}(?:[.,]\d+)?"
    r")"
)


def extract_timestamp(text: str, default_year: int | None = None) -> datetime | None:
    match = TIMESTAMP_PATTERN.search(text)
    if not match:
        return None
    return parse_timestamp(match.group("timestamp"), default_year=default_year)


def parse_timestamp(value: str, default_year: int | None = None) -> datetime | None:
    normalized = value.strip().replace(",", ".").replace("T", " ")
    if normalized.endswith("Z"):
        normalized = normalized[:-1]
    normalized = re.sub(r"([+-]\d{2}):?(\d{2})$", "", normalized).strip()

    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(normalized, fmt)
        except ValueError:
            pass

    year = default_year or datetime.now().year
    for fmt in ("%d.%m %H:%M:%S.%f", "%d.%m %H:%M:%S"):
        try:
            parsed = datetime.strptime(normalized, fmt)
            return parsed.replace(year=year)
        except ValueError:
            pass
    return None
