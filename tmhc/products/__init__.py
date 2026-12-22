"""The products the tool reports on - one folder each.

    tmhc/products/<product>/
        rules.yaml               settings checked, Trend recommendations, gap wording
        ocr.yaml                 what to read from which console screenshot
        report_template.docx     the Word report (house style, {{tokens}})
        efficacy_template.pptx   the Product Efficacy presentation
        plugin.py                the product's part of the pipeline (see below)
        ...                      export readers, derived values, report / slide text
        tools/                   scripts that (re)make the templates

plugin.py may define, all optional:

    load_exports(hc, logs_dir, prof, opts, say)   read the logs zip
    derive(hc, rules)                             values worked out from other values
    findings(hc) -> list[str]                     executive-summary bullets
    prepare_report(doc, hc)                       change the Word template before it is filled
    fill_gaps(doc, hc)                            the gap tables (default: server + policy tables)
    report_mapping(doc, hc, mapping)              extra {{token}} values / pictures in the Word report
    build_deck(deck, hc, logs_dir, product)       the presentation slides
    check_logs(names) -> list[str]                upload check of the logs zip (website)

Everything else - the website, the pipeline, screenshot reading, the checklist,
the rule engine, Word / PowerPoint helpers - is shared and lives outside this
folder. A new product is a new folder plus one entry in PRODUCTS.
"""
from __future__ import annotations

import re
from collections import OrderedDict
from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path
from types import ModuleType
from typing import Optional

HERE = Path(__file__).resolve().parent


@dataclass(frozen=True)
class Product:
    short: str                     # SEP / SWP / CECP / CEGP - tabs, file names, profile folders
    name: str                      # the product name in profiles and reports
    rules: str                     # rule-pack name kept in profiles (options.rules)
    exec_label: str = ""           # product name in the executive summary table
    # latest agent builds the website asks for: (profile key, label, example)
    build_fields: tuple = field(default_factory=tuple)
    aliases: tuple = field(default_factory=tuple)     # other names the product went by
    fill: str = "ocr"              # how settings are filled by default: "ocr" (screenshots) or "manual"
    evidence: str = ""             # what to upload (product picker on the website)
    settings_how: str = ""         # how the settings get into the report (product picker)
    # step 2 of a report ("Settings"): exports some settings rows are read from, uploaded before
    # filling the table - (what to export, file types accepted); empty = the table is all
    settings_exports: tuple = ("", "")
    detections: str = ""           # step 3 ("Detections and presentation"): what the logs zip holds
    # step 2 upload slots besides the screenshots: (slot, label, accept, hint, optional)
    #   "exports"   - the policy export(s): a zip is unpacked, only the export files are kept
    #   "computers" - the computer / agent list CSV, saved under the name the reader looks for
    uploads: tuple = ()

    @property
    def folder(self) -> Path:
        return HERE / self.short.lower()

    @property
    def rules_file(self) -> Path:
        return self.folder / "rules.yaml"

    @property
    def ocr_file(self) -> Path:
        return self.folder / "ocr.yaml"

    @property
    def report_template(self) -> Path:
        return self.folder / "report_template.docx"

    @property
    def efficacy_template(self) -> Path:
        return self.folder / "efficacy_template.pptx"

    @property
    def plugin(self) -> ModuleType:
        return import_module(f"tmhc.products.{self.short.lower()}.plugin")

    def hook(self, name: str):
        """The plugin's function `name`, or None."""
        return getattr(self.plugin, name, None)


PRODUCTS: "OrderedDict[str, Product]" = OrderedDict((p.short, p) for p in [
    Product("SEP", "Standard Endpoint Protection", "apexone_sep",
            build_fields=(("latest_agent_build", "Latest Apex One agent build", "14.0.20958"),),
            evidence="Screenshots Word file + logs zip (.cmpolicy policy export, agent list CSV)",
            settings_how="Read from the policy export and the screenshots (OCR)",
            settings_exports=("the .cmpolicy policy export and the Apex One Security Agent List CSV (or a zip "
                              "with them)", ".cmpolicy,.csv,.zip"),
            detections="zip with the detection log CSVs (virus/malware, behaviour monitoring ...)",
            uploads=(("exports", "Policy export", ".cmpolicy,.zip", "the .cmpolicy file, or a zip with it", False),
                     ("computers", "Agent list", ".csv", "Apex One Security Agent List CSV", True))),
    Product("SWP", "Server & Workload Protection", "swp", exec_label="Vision one Server and workload Protection",
            build_fields=(("latest_dsa_windows", "Latest Windows agent build", "20.0.3.29020"),
                          ("latest_dsa_linux", "Latest Linux agent build", "20.0.3.28120")),
            evidence="Screenshots Word file + logs zip (Computers.csv, policy .xml exports, IPS / Log Inspection events)",
            settings_how="Read from the exports and the screenshots (OCR)",
            settings_exports=("Computers.csv and the policy .xml exports (or a zip with them)", ".csv,.xml,.zip"),
            detections="zip with the Intrusion Prevention and Log Inspection event CSVs",
            uploads=(("exports", "Policy exports zip", ".zip,.xml", "zip with the policy .xml exports (or the .xml files)", False),
                     ("computers", "Computer list", ".csv", "Computers.csv export", True))),
    Product("CECP", "Cloud Email and Collaboration Protection", "cecp",
            exec_label="TrendAI Cloud Email and Collaboration Protection",
            aliases=("cas", "cloud app security", "email and collaboration"),
            evidence="Screenshots Word file + logs zip (detection log result.csv, monthly report PDF)",
            settings_how="Pick the client's services; read from screenshots (OCR) or fill in manually",
            detections="zip with the detection log export (result.csv) and the monthly report PDF"),
    Product("CEGP", "Cloud Email Gateway Protection", "cegp",
            exec_label="TrendAI Cloud Email Gateway Protection",
            aliases=("email gateway", "email security", "tmems"),
            evidence="Screenshots Word file + logs zip (detection log exports, .csv or .csv.zip)",
            settings_how="Read from screenshots (OCR) or fill in manually - the detections come from the logs",
            detections="zip with the detection log exports (.csv or .csv.zip - Spam and the other threats)"),
])
DEFAULT = PRODUCTS["SEP"]


def get(short: Optional[str]) -> Product:
    """Product by short name (SEP / SWP / CECP); SEP when unknown."""
    return PRODUCTS.get(str(short or "").upper(), DEFAULT)


def by_rules(rules_name: Optional[str]) -> Optional[Product]:
    """Product of a rule-pack name (options.rules) - None for a pack file outside the products."""
    for p in PRODUCTS.values():
        if p.rules == str(rules_name or "").strip():
            return p
    return None


def by_name(product: Optional[str]) -> Product:
    """Product from a profile's `product` (full name or short name); SEP when unknown."""
    text = str(product or "").strip().lower()
    for p in PRODUCTS.values():
        if text in (p.name.lower(), p.short.lower()):
            return p
    for p in PRODUCTS.values():                     # older spellings ("CECP / CAS", "Cloud App Security"...)
        if any(re.search(rf"\b{re.escape(a)}\b", text) for a in (p.short.lower(), p.name.lower(), *p.aliases)):
            return p
    return DEFAULT


def rules_path(name: str) -> Path:
    """File of a rule pack: a product's rules.yaml, or a path to a pack of your own."""
    p = by_rules(name)
    return p.rules_file if p else Path(name)


def ocr_path(pack: str) -> Path:
    p = by_rules(pack)
    return p.ocr_file if p else Path(pack).with_name(Path(pack).stem + "_ocr.yaml")
