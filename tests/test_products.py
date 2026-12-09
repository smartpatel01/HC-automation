"""One tool, one folder per product (tmhc/products/<product>)."""
import yaml

from tmhc import products
from tmhc.cli import build

HOOKS = ("load_exports", "derive", "findings", "prepare_report", "fill_gaps", "report_mapping", "build_deck",
         "check_logs")


def test_every_product_has_its_files_and_hooks():
    assert list(products.PRODUCTS) == ["SEP", "SWP", "CECP", "CEGP"]
    for p in products.PRODUCTS.values():
        for f in (p.rules_file, p.ocr_file, p.report_template, p.efficacy_template):
            assert f.exists(), f
        assert yaml.safe_load(p.rules_file.read_text(encoding="utf-8"))["meta"]["short"].upper() == p.short
        plugin = p.plugin
        for name in ("load_exports", "findings", "build_deck", "check_logs"):     # every product has these
            assert callable(getattr(plugin, name)), (p.short, name)
        assert set(getattr(plugin, "__all__", [])) <= set(HOOKS), p.short


def test_lookups():
    assert products.by_rules("cecp").short == "CECP" and products.by_rules("my_pack.yaml") is None
    assert products.by_name("Server & Workload Protection").short == "SWP"
    assert products.by_name("CECP / CAS").short == "CECP" and products.by_name("Cloud App Security").short == "CECP"
    assert products.by_name("something else").short == "SEP"
    assert products.rules_path("swp") == products.get("SWP").rules_file
    assert products.ocr_path("apexone_sep") == products.get("SEP").ocr_file


def test_sep_word_report_and_presentation(tmp_path):
    prof = {"client_name": "Acme Industries", "product": "Standard Endpoint Protection", "quarter": "Q4 2026",
            "check_date": "2026-10-27", "report_date": "2026-11-18", "prepared_by": "Analyst",
            "approved_by": "Boss", "account_owner": "Owner", "latest_agent_build": "14.0.20958", "evidence": {},
            "options": {"rules": "apexone_sep", "reader": "none"},
            "manual_facts": {"license.expiry": "2027-05-01", "license.seats": 500}}
    (tmp_path / "profile.yaml").write_text(yaml.safe_dump(prof))
    hc = build(tmp_path / "profile.yaml")
    out = sorted(p.name for p in (tmp_path / "output").iterdir())
    assert out == ["Acme_SEP_Health_Check_Report_Nov_2026.docx", "Acme_SEP_Health_Check_Report_Nov_2026_review.xlsx",
                   "Acme_SEP_Product_Efficacy_Report_Nov_2026.pptx"]
    assert not [w for w in hc.warnings if "presentation not built" in w]


def test_console_tabs_come_from_the_products():
    from tmhc.web import app as webapp
    assert list(webapp.PRODUCT_INFO) == list(products.PRODUCTS)
    assert webapp.BUILD_FIELDS["SWP"][1][0] == "latest_dsa_linux" and "CECP" not in webapp.BUILD_FIELDS
    assert webapp.product_short({"options": {"rules": "swp"}}) == "SWP"
    assert webapp.product_short("Cloud Email and Collaboration Protection") == "CECP"
