from __future__ import annotations

import re


DOMAIN_RULES: tuple[tuple[re.Pattern[str], tuple[str, ...]], ...] = (
    (
        re.compile(r"\b(?:мрц|mrc|mrp|maximum retail|максимальн\w+\s+розничн\w+)\b", re.IGNORECASE),
        (
            "mrc",
            "mrp",
            "minPrice",
            "minimumPrice",
            "maxRetailPrice",
            "maximumRetailPrice",
            "minimalRetailPrice",
            "getMinimalRetailPrice",
            "PRICE_BY_MRP",
            "sellByMRP",
            "MRPPriceFilter",
        ),
    ),
    (
        re.compile(r"\b(?:табак\w*|сигарет\w*|tobacco|ciggy|cigarette\w*)\b", re.IGNORECASE),
        ("tobacco", "ciggy", "ProductCiggyEntity", "validateCiggy", "cigarette"),
    ),
    (
        re.compile(r"\b(?:маркир\w*|марка|марке|марки|км|код\s+маркировки|cis|datamatrix|data matrix)\b", re.IGNORECASE),
        ("mark", "marked", "marking", "cis", "dataMatrix", "DataMatrix", "excise", "getPriceFromExcise"),
    ),
    (
        re.compile(r"\b(?:цена|ценой|цену|price|стоимост\w*)\b", re.IGNORECASE),
        ("price", "setPrice", "getPrice", "basePrice", "retailPrice", "PriceFilter"),
    ),
    (
        re.compile(r"\b(?:емц|emc|минимальн\w+\s+цен\w+|ниже\s+емц)\b", re.IGNORECASE),
        ("emc", "minPrice", "minimumPrice", "priceLimit"),
    ),
    (
        re.compile(r"\b(?:возраст\w*|age)\b", re.IGNORECASE),
        (
            "age",
            "confirmAge",
            "ageConfirmation",
            "confirmAgeDialog",
            "isConfirmAgeDialogShowing",
            "closeConfirmAgeDialogForm",
            "onConfirmAgeDialogSkipped",
            "setPurchaseAgeConfirmationSkipped",
            "SHOW_AGE_CONFIRM_DIALOG",
            "AgeLimitHelper",
            "adult",
        ),
    ),
    (
        re.compile(r"\b(?:скан\w*|scan\w*|barcode|баркод\w*)\b", re.IGNORECASE),
        ("processBarcode", "onBarcodeCode", "EVENT_BARCODE", "processScannedMark", "processScannedExciseForAdd"),
    ),
    (
        re.compile(r"\b(?:акциз\w*|excise)\b", re.IGNORECASE),
        ("excise", "Excise", "ExciseValidation", "validatePurchase"),
    ),
)


LOW_VALUE_DOMAIN_TERMS = {
    "item",
    "product",
    "sale",
    "check",
    "cash",
    "shop",
    "error",
    "warning",
    "settings",
}


def extract_domain_terms(*texts: str | None, extra_terms: tuple[str, ...] = ()) -> tuple[str, ...]:
    source = "\n".join(text for text in texts if text)
    terms: list[str] = []
    for pattern, mapped_terms in DOMAIN_RULES:
        if pattern.search(source):
            terms.extend(mapped_terms)

    terms.extend(_scenario_terms(source))

    terms.extend(_extract_code_like_terms(source))
    terms.extend(extra_terms)
    return tuple(dict.fromkeys(term for term in terms if is_useful_domain_term(term)))


def is_useful_domain_term(term: str) -> bool:
    value = term.strip()
    if len(value) < 3:
        return False
    if value.lower() in LOW_VALUE_DOMAIN_TERMS:
        return False
    if len(value) > 80:
        return False
    return True


def _extract_code_like_terms(text: str) -> tuple[str, ...]:
    terms: list[str] = []
    for value in re.findall(r"\b[A-Z][A-Za-z0-9_]{3,}\b", text):
        if not value.isupper():
            terms.append(value)
    for value in re.findall(r"\b(?:set|get|is|has|validate|process|create)[A-Z][A-Za-z0-9_]{3,}\b", text):
        terms.append(value)
    return tuple(terms)


def _scenario_terms(text: str) -> tuple[str, ...]:
    lowered = text.lower()
    has_age_dialog = bool(re.search(r"возраст|age|подтверждени[ея]\s+возраста", lowered))
    has_mark_scan = bool(re.search(r"скан|scan|км|код\s+маркировки|марка|barcode|datamatrix", lowered))
    has_second_scan = bool(re.search(r"друг\w+\s+пачк|втор\w+|повторн\w+|another|second", lowered))
    if has_age_dialog and has_mark_scan:
        terms = [
            "GoodsCiggyProcessor",
            "processBarcode",
            "isConfirmAgeDialogShowing",
            "isMarkedProductWithoutMark",
            "closeConfirmAgeDialogForm",
            "processScannedMark",
            "setPurchaseAgeConfirmationSkipped",
            "processScannedExciseForAdd",
            "processAfterAccepted",
        ]
        if has_second_scan:
            terms.extend(("onConfirmAgeDialogSkipped", "sendEventScanOutCheck"))
        return tuple(terms)
    return ()
