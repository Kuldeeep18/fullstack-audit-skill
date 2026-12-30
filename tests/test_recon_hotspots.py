"""Unit tests for xxe-python-xml, django-orm-kwargs, and browser-ssrf-html hotspot rules (#129)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RECON = ROOT / "fullstack-audit" / "scripts" / "recon.py"


def _scan(tmp_path: Path, filename: str, source: str) -> dict:
    """Write a single source file, run recon.py, and return hotspots dict."""
    target = tmp_path / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(source, encoding="utf-8")
    out_json = tmp_path / "report.json"
    proc = subprocess.run(
        [sys.executable, str(RECON), str(tmp_path), "--json", str(out_json)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(out_json.read_text(encoding="utf-8"))["hotspots"]


# --- xxe-python-xml --------------------------------------------------------


def test_xxe_python_xml_flags_stdlib_and_lxml(tmp_path):
    hotspots = _scan(
        tmp_path,
        "xml_parser.py",
        (
            "import xml.etree.ElementTree as ET\n"
            "from xml.dom import minidom\n"
            "import xml.sax\n"
            "from lxml import etree\n"
            "\n"
            "def parse_all(raw, path):\n"
            "    ET.fromstring(raw)\n"
            "    ET.parse(path)\n"
            "    minidom.parseString(raw)\n"
            "    minidom.parse(path)\n"
            "    xml.sax.parseString(raw, handler)\n"
            "    etree.fromstring(raw)\n"
            "    etree.parse(path)\n"
        ),
    )
    assert "xxe-python-xml" in hotspots
    locs = {hit["loc"] for hit in hotspots["xxe-python-xml"]["hits"]}
    assert locs == {f"xml_parser.py:{ln}" for ln in range(7, 14)}


def test_xxe_python_xml_silent_with_defusedxml(tmp_path):
    hotspots = _scan(
        tmp_path,
        "safe_xml.py",
        (
            "from defusedxml import ElementTree as ET\n"
            "from defusedxml.minidom import parseString\n"
            "\n"
            "def parse_safe(raw, path):\n"
            "    ET.fromstring(raw)\n"
            "    ET.parse(path)\n"
            "    parseString(raw)\n"
        ),
    )
    assert "xxe-python-xml" not in hotspots


def test_xxe_python_xml_silent_when_defusedxml_replaces_stdlib_import(tmp_path):
    hotspots = _scan(
        tmp_path,
        "mixed_safe_xml.py",
        (
            "import xml.etree.ElementTree as StdET\n"
            "import defusedxml.ElementTree as ET\n"
            "\n"
            "def parse_safe(raw):\n"
            "    return ET.fromstring(raw)\n"
        ),
    )
    assert "xxe-python-xml" not in hotspots


def test_xxe_python_xml_ignores_file_without_xml_import(tmp_path):
    hotspots = _scan(
        tmp_path,
        "not_xml.py",
        (
            "class ET:\n"
            "    @staticmethod\n"
            "    def fromstring(s):\n"
            "        return s\n"
            "\n"
            "ET.fromstring('hello')\n"
        ),
    )
    assert "xxe-python-xml" not in hotspots


# --- django-orm-kwargs -----------------------------------------------------


def test_django_orm_kwargs_flags_request_unpacking(tmp_path):
    hotspots = _scan(
        tmp_path,
        "views.py",
        (
            "def search(request):\n"
            "    a = User.objects.filter(**request.GET.dict())\n"
            "    b = User.objects.exclude(**request.POST.dict())\n"
            "    c = User.objects.get(**request.data)\n"
            "    d = Order.objects.filter(active=True, **request.GET)\n"
            "    return a, b, c, d\n"
        ),
    )
    assert "django-orm-kwargs" in hotspots
    locs = {hit["loc"] for hit in hotspots["django-orm-kwargs"]["hits"]}
    assert locs == {f"views.py:{ln}" for ln in (2, 3, 4, 5)}


def test_django_orm_kwargs_silent_on_explicit_kwargs_and_dict(tmp_path):
    hotspots = _scan(
        tmp_path,
        "safe_views.py",
        (
            "def search(request):\n"
            "    filters = {'status': 'open'}\n"
            "    a = Order.objects.filter(**filters)\n"
            "    b = Order.objects.filter(name=request.GET.get('name'))\n"
            "    c = Order.objects.exclude(**{'is_deleted': True})\n"
            "    d = Order.objects.get(pk=request.user.pk)\n"
            "    return a, b, c, d\n"
        ),
    )
    assert "django-orm-kwargs" not in hotspots


# --- browser-ssrf-html -----------------------------------------------------


def test_browser_ssrf_html_flags_puppeteer_and_playwright_non_literals(tmp_path):
    hs_js = _scan(
        tmp_path / "js",
        "render.js",
        (
            "import puppeteer from 'puppeteer';\n"
            "\n"
            "async function render(userUrl, userHtml, host, path) {\n"
            "  const browser = await puppeteer.launch();\n"
            "  const page = await browser.newPage();\n"
            "  await page.goto(userUrl);\n"
            "  await page.goto(`https://${host}/preview`);\n"
            "  await page.goto('https://example.com/' + path);\n"
            "  await page.setContent(userHtml);\n"
            "  await page.setContent(`<h1>${host}</h1>`);\n"
            "}\n"
        ),
    )
    assert "browser-ssrf-html" in hs_js
    locs = {hit["loc"] for hit in hs_js["browser-ssrf-html"]["hits"]}
    assert locs == {f"render.js:{ln}" for ln in (6, 7, 8, 9, 10)}
    assert all(not hit["test"] for hit in hs_js["browser-ssrf-html"]["hits"])

    hs_py = _scan(
        tmp_path / "py",
        "scrape.py",
        (
            "from playwright.sync_api import sync_playwright\n"
            "\n"
            "def render(url, html):\n"
            "    with sync_playwright() as p:\n"
            "        page = p.chromium.launch().new_page()\n"
            "        page.goto(url)\n"
            "        page.set_content(html)\n"
        ),
    )
    assert "browser-ssrf-html" in hs_py
    py_locs = {hit["loc"] for hit in hs_py["browser-ssrf-html"]["hits"]}
    assert py_locs == {"scrape.py:6", "scrape.py:7"}


def test_browser_ssrf_html_silent_on_literals_and_without_import(tmp_path):
    hs_literal = _scan(
        tmp_path / "literal",
        "safe_render.js",
        (
            "const { chromium } = require('playwright');\n"
            "\n"
            "async function run() {\n"
            "  const page = await chromium.launch().newPage();\n"
            "  await page.goto('http://localhost:3000');\n"
            "  await page.goto(\"http://localhost:3000/dashboard\", { waitUntil: 'load' });\n"
            "  await page.goto(`http://localhost:3000/static`);\n"
            "  await page.setContent('<h1>Hello</h1>');\n"
            "  await page.setContent(`<p>Static</p>`);\n"
            "}\n"
        ),
    )
    assert "browser-ssrf-html" not in hs_literal

    hs_no_import = _scan(
        tmp_path / "no_import",
        "router.js",
        (
            "export function navigate(page, target) {\n"
            "  page.goto(target);\n"
            "  page.setContent(target);\n"
            "}\n"
        ),
    )
    assert "browser-ssrf-html" not in hs_no_import


def test_browser_ssrf_html_marks_test_files(tmp_path):
    hotspots = _scan(
        tmp_path,
        "tests/e2e.spec.js",
        (
            "import { test } from '@playwright/test';\n"
            "\n"
            "test('dynamic', async ({ page }) => {\n"
            "  const url = process.env.BASE_URL;\n"
            "  await page.goto(url);\n"
            "});\n"
        ),
    )
    assert "browser-ssrf-html" in hotspots
    assert hotspots["browser-ssrf-html"]["hits"][0]["test"] is True
