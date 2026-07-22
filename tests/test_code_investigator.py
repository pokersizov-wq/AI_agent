from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from logwise_agent.code_investigator import CodeInvestigator
from logwise_agent.domain_terms import extract_domain_terms


class DomainCodeInvestigationTests(TestCase):
    def test_extracts_retail_mark_terms_from_russian_context(self):
        terms = extract_domain_terms(
            "Продажа табака ниже МРЦ. КМ содержит МРЦ 265 руб.",
            "Цена должна быть взята из марки.",
        )

        self.assertIn("mrc", terms)
        self.assertIn("mrp", terms)
        self.assertIn("tobacco", terms)
        self.assertIn("ciggy", terms)
        self.assertIn("price", terms)
        self.assertIn("mark", terms)

    def test_extracts_age_dialog_scan_flow_terms(self):
        terms = extract_domain_terms(
            "Касса выводит окно подтверждения возраста. Кассир сканирует КМ с другой пачки.",
            "После закрытия окна товар должен добавиться с ценой из марки.",
        )

        self.assertIn("GoodsCiggyProcessor", terms)
        self.assertIn("processBarcode", terms)
        self.assertIn("isConfirmAgeDialogShowing", terms)
        self.assertIn("processScannedMark", terms)
        self.assertIn("processScannedExciseForAdd", terms)

    def test_ranks_domain_price_code_above_processing_url_noise(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            repo = root / "repo"
            domain_dir = repo / "src" / "main" / "java" / "ru" / "company" / "mark" / "price"
            noise_dir = repo / "src" / "main" / "java" / "ru" / "company" / "gateway"
            domain_dir.mkdir(parents=True)
            noise_dir.mkdir(parents=True)
            (domain_dir / "CiggyMrcPriceService.java").write_text(
                "\n".join(
                    [
                        "class CiggyMrcPriceService {",
                        "  boolean validateCiggy = true;",
                        "  long mrc;",
                        "  long mrp;",
                        "  long choosePrice(MarkData mark, ProductCiggyEntity product) {",
                        "    long price = product.getPrice();",
                        "    return mark.getMrp() > 0 ? mark.getMrp() : price;",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            (noise_dir / "GatewaySettings.java").write_text(
                "class GatewaySettings { String processingUrl; }\n",
                encoding="utf-8",
            )

            terms = extract_domain_terms(
                "Касса продает табак ниже МРЦ",
                "Цена должна быть из марки",
                extra_terms=("processingUrl",),
            )
            findings = CodeInvestigator(max_findings=5).investigate((repo,), terms)

            self.assertTrue(findings)
            self.assertEqual(findings[0].file_path.name, "CiggyMrcPriceService.java")
            self.assertIn("mrc", findings[0].matched_terms)
            self.assertIn("price", findings[0].matched_terms)
            self.assertNotEqual(findings[0].file_path.name, "GatewaySettings.java")

    def test_promotes_age_dialog_barcode_flow_code(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            repo = root / "repo"
            flow_dir = repo / "src" / "main" / "java" / "ru" / "company" / "touch2" / "plugins" / "goods"
            price_dir = repo / "src" / "main" / "java" / "ru" / "company" / "catalog"
            flow_dir.mkdir(parents=True)
            price_dir.mkdir(parents=True)
            (flow_dir / "GoodsCiggyProcessor.java").write_text(
                "\n".join(
                    [
                        "class GoodsCiggyProcessor {",
                        "  protected void processBarcode(String barcode) {",
                        "    if (isConfirmAgeDialogShowing() && isMarkedProductWithoutMark()) {",
                        "      closeConfirmAgeDialogForm();",
                        "      plugin.processScannedMark(barcode);",
                        "      plugin.setPurchaseAgeConfirmationSkipped(true);",
                        "    }",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )
            (price_dir / "ProductCiggyController.java").write_text(
                "\n".join(
                    [
                        "class ProductCiggyController {",
                        "  Optional getPriceFromExcise(ProductCiggyEntity product, MarkData mark) {",
                        "    return Optional.of(mark.getMinimalRetailPrice());",
                        "  }",
                        "}",
                    ]
                ),
                encoding="utf-8",
            )

            terms = extract_domain_terms(
                "Окно подтверждения возраста открыто, кассир сканирует КМ с другой пачки табака.",
                "Цена должна быть из марки.",
            )
            findings = CodeInvestigator(max_findings=5).investigate((repo,), terms)

            self.assertTrue(findings)
            self.assertEqual(findings[0].file_path.name, "GoodsCiggyProcessor.java")
            self.assertIn("processBarcode", findings[0].matched_terms)
            self.assertIn("processScannedMark", findings[0].matched_terms)
