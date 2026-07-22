from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from .code_search import IGNORED_DIRS, SOURCE_EXTENSIONS
from .domain_terms import is_useful_domain_term
from .triage_models import CodeInvestigationFinding


MAX_FILE_BYTES = 1_500_000
PATH_BOOST_TOKENS = {
    "barcode": 0.35,
    "cash": 0.12,
    "catalog": 0.16,
    "ciggy": 0.5,
    "excise": 0.45,
    "mark": 0.45,
    "price": 0.35,
    "product": 0.18,
    "receipt": 0.18,
    "sale": 0.12,
    "tobacco": 0.5,
    "validation": 0.3,
}
PREFERRED_PATH_TOKENS = {
    "setretail10_cash": 0.45,
    "goodsciggyplugin": 0.55,
    "goodsciggyprocessor": 0.85,
    "/plugins/": 0.15,
    "/src/main/": 0.25,
    "/touch2/": 0.2,
}
LOWER_PRIORITY_PATH_TOKENS = {
    "/src/test/": 1.2,
    "/teststand/": 0.8,
    "/robot": 0.55,
    "/sco/": 0.45,
    "setretail10_sco": 0.45,
}
HIGH_VALUE_TERMS = {
    "ciggy",
    "tobacco",
    "mrc",
    "mrp",
    "minPrice",
    "minimumPrice",
    "maxRetailPrice",
    "maximumRetailPrice",
    "ProductCiggyEntity",
    "getMinimalRetailPrice",
    "getPriceFromExcise",
    "minimalRetailPrice",
    "MRPPriceFilter",
    "PRICE_BY_MRP",
    "PriceFilter",
    "sellByMRP",
    "validateCiggy",
}
FLOW_CONTROL_TERMS = {
    "AgeLimitHelper",
    "closeConfirmAgeDialogForm",
    "confirmAge",
    "confirmAgeDialog",
    "EVENT_BARCODE",
    "GoodsCiggyProcessor",
    "isConfirmAgeDialogShowing",
    "isMarkedProductWithoutMark",
    "onBarcodeCode",
    "onConfirmAgeDialogSkipped",
    "processAfterAccepted",
    "processBarcode",
    "processScannedExciseForAdd",
    "processScannedMark",
    "sendEventScanOutCheck",
    "setPurchaseAgeConfirmationSkipped",
    "SHOW_AGE_CONFIRM_DIALOG",
}
LOW_VALUE_TERMS = {
    "processingUrl",
    "GatewayLogger",
    "connectionTimeout",
    "socketTimeout",
    "batchesPerRequest",
    "updateBatchInterval",
    "bonusesDisabled",
}


class CodeInvestigator:
    def __init__(self, max_findings: int = 18, context_lines: int = 18) -> None:
        self.max_findings = max_findings
        self.context_lines = context_lines

    def investigate(
        self,
        repo_paths: tuple[Path, ...],
        terms: tuple[str, ...],
    ) -> tuple[CodeInvestigationFinding, ...]:
        normalized_terms = self._normalize_terms(terms)
        if not normalized_terms:
            return ()

        findings: dict[Path, CodeInvestigationFinding] = {}
        for repo_path in repo_paths:
            for path in self._iter_source_files(repo_path.resolve()):
                finding = self._inspect_file(repo_path.resolve(), path, normalized_terms)
                if finding is None:
                    continue
                existing = findings.get(path)
                if existing is None or finding.score > existing.score:
                    findings[path] = finding

        return tuple(
            sorted(findings.values(), key=lambda item: (-item.score, str(item.file_path)))[0 : self.max_findings]
        )

    def _normalize_terms(self, terms: tuple[str, ...]) -> tuple[str, ...]:
        selected: list[str] = []
        for term in terms:
            value = term.strip()
            if not is_useful_domain_term(value) or value in LOW_VALUE_TERMS:
                continue
            selected.append(value)
        return tuple(dict.fromkeys(selected))

    def _iter_source_files(self, repo_path: Path) -> Iterable[Path]:
        if not repo_path.exists():
            return
        for path in repo_path.rglob("*"):
            if not path.is_file():
                continue
            if any(part in IGNORED_DIRS for part in path.parts):
                continue
            if path.suffix.lower() not in SOURCE_EXTENSIONS:
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield path

    def _inspect_file(
        self,
        repo_path: Path,
        path: Path,
        terms: tuple[str, ...],
    ) -> CodeInvestigationFinding | None:
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return None

        matches: dict[str, int] = {}
        for term in terms:
            line_number = self._first_match_line(lines, term)
            if line_number is not None:
                matches[term] = line_number

        if not matches:
            return None

        best_line = self._best_match_line(lines, tuple(matches))
        score = self._score(path, tuple(matches), lines, terms)
        if score < 0.35:
            return None

        return CodeInvestigationFinding(
            repo_path=repo_path,
            file_path=path,
            line_number=best_line,
            matched_terms=tuple(sorted(matches, key=lambda item: (-self._term_weight(item), item))),
            score=round(score, 3),
            reason=self._reason(path, tuple(matches)),
            excerpt=self._excerpt(lines, best_line),
        )

    def _first_match_line(self, lines: list[str], term: str) -> int | None:
        pattern = re.compile(re.escape(term), re.IGNORECASE)
        for index, line in enumerate(lines, start=1):
            if pattern.search(line):
                return index
        return None

    def _best_match_line(self, lines: list[str], matched_terms: tuple[str, ...]) -> int:
        best_line = 1
        best_score = -1.0
        patterns = [(term, re.compile(re.escape(term), re.IGNORECASE)) for term in matched_terms]
        for index, line in enumerate(lines, start=1):
            line_score = 0.0
            for term, pattern in patterns:
                if pattern.search(line):
                    line_score += self._term_weight(term)
            stripped = line.strip()
            if line_score and re.search(r"\b(if|return|new|set|get|validate|process|price)\b", stripped, re.IGNORECASE):
                line_score += 0.25
            if line_score > best_score:
                best_score = line_score
                best_line = index
        return best_line

    def _score(self, path: Path, matched_terms: tuple[str, ...], lines: list[str], all_terms: tuple[str, ...]) -> float:
        score = sum(self._term_weight(term) for term in matched_terms)
        lowered_path = path.as_posix().lower()
        for token, boost in PATH_BOOST_TOKENS.items():
            if token in lowered_path:
                score += boost
        for token, boost in PREFERRED_PATH_TOKENS.items():
            if token in lowered_path:
                score += boost
        for token, penalty in LOWER_PRIORITY_PATH_TOKENS.items():
            if token in lowered_path:
                score -= penalty
        if path.suffix.lower() in {".java", ".kt"}:
            score += 0.18
        if self._looks_like_test(path):
            score -= 0.85
        if self._is_other_product_flow_for_ciggy_context(path, matched_terms, all_terms):
            score -= 8.0

        lowered_text = "\n".join(lines[:1200]).lower()
        if any(term.lower() in lowered_text for term in ("price", "mrc", "mrp", "minprice")) and any(
            term.lower() in lowered_text for term in ("mark", "excise", "ciggy", "tobacco", "datamatrix")
        ):
            score += 0.8
        if any(term in matched_terms for term in FLOW_CONTROL_TERMS) and any(
            term.lower() in lowered_text for term in ("mark", "excise", "barcode", "ciggy")
        ):
            score += 1.2
        if len(matched_terms) >= 3:
            score += 0.35
        if matched_terms and set(matched_terms).issubset(LOW_VALUE_TERMS):
            score -= 2.0
        return max(score, 0.0)

    def _is_other_product_flow_for_ciggy_context(
        self,
        path: Path,
        matched_terms: tuple[str, ...],
        all_terms: tuple[str, ...],
    ) -> bool:
        requested_ciggy = any(term in all_terms for term in ("ciggy", "tobacco", "ProductCiggyEntity", "validateCiggy"))
        if not requested_ciggy:
            return False
        matched_ciggy = any(term in matched_terms for term in ("ciggy", "tobacco", "ProductCiggyEntity", "validateCiggy"))
        if matched_ciggy:
            return False
        lowered_path = path.as_posix().lower()
        return any(token in lowered_path for token in ("/impl/spirits/", "/impl/piece/", "/impl/weight/", "/impl/clothing/"))

    def _term_weight(self, term: str) -> float:
        if term in FLOW_CONTROL_TERMS:
            return 1.05
        if term in HIGH_VALUE_TERMS:
            return 0.9
        lowered = term.lower()
        if lowered in {"price", "setprice", "getprice", "baseprice", "retailprice"}:
            return 0.35
        if lowered in {"mark", "marked", "marking", "cis", "excise", "datamatrix"}:
            return 0.42
        if len(term) > 20:
            return 0.45
        return 0.25

    def _looks_like_test(self, path: Path) -> bool:
        text = path.as_posix().lower()
        return "/test/" in text or "/tests/" in text or path.name.lower().endswith("test.java")

    def _reason(self, path: Path, matched_terms: tuple[str, ...]) -> str:
        labels: list[str] = []
        lowered_path = path.as_posix().lower()
        if any(token in lowered_path for token in ("mark", "excise", "validation", "barcode")):
            labels.append("path is in mark/excise/barcode/validation area")
        if any(term in HIGH_VALUE_TERMS for term in matched_terms):
            labels.append("contains high-value price/tobacco/MRC terms")
        if any(term in FLOW_CONTROL_TERMS for term in matched_terms):
            labels.append("contains age-dialog/barcode control-flow terms")
        if any(term.lower() in {"price", "setprice", "getprice", "minprice"} for term in matched_terms):
            labels.append("contains price logic")
        if not labels:
            labels.append("matches incident domain terms")
        return "; ".join(labels)

    def _excerpt(self, lines: list[str], line_number: int) -> str:
        start = max(0, line_number - self.context_lines - 1)
        end = min(len(lines), line_number + self.context_lines)
        return "\n".join(f"{index + 1}: {lines[index]}" for index in range(start, end))
