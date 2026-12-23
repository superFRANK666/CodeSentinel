"""Exercise the generated offline HTML in Chrome. Only needed for UI verification."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from jsonschema import Draft202012Validator
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "review"


def validator(name):
    path = ROOT / "schemas" / f"{name}.schema.json"
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def check_contracts(temp):
    snapshot = validator("snapshot")
    review = validator("compare")
    for filename in ("before.json", "after.json"):
        snapshot.validate(json.loads((EXAMPLE / filename).read_text(encoding="utf-8")))
    for flags in ([], ["--summary-only"]):
        result = subprocess.run(
            [
                sys.executable,
                ROOT / "main.py",
                "compare",
                EXAMPLE / "before.json",
                EXAMPLE / "after.json",
                "--format",
                "json",
                *flags,
            ],
            cwd=temp,
            timeout=30,
            capture_output=True,
            check=True,
        )
        review.validate(json.loads(result.stdout))


def check_scan_page(page, temp):
    source = Path(temp) / "scan"
    source.mkdir()
    (source / "sample.py").write_text("x = 1")
    (source / "partial.py").write_text("def (")
    output = Path(temp) / "scan.html"
    result = subprocess.run([sys.executable, ROOT / "main.py", source, "--no-cache", "-f", "html", "-o", output],
                            cwd=temp, capture_output=True, timeout=30)
    assert result.returncode == 1 and output.exists(), result.stderr
    page.goto(output.as_uri())
    for theme in ("light", "dark"):
        page.emulate_media(color_scheme=theme, reduced_motion="reduce")
        for width in (320, 390, 768, 1280):
            page.set_viewport_size({"width": width, "height": 820})
            assert page.evaluate("document.body.scrollWidth <= window.innerWidth"), (theme, width)
    rows = page.locator(".file-result:visible")
    assert rows.count() == 2 and "扫描不完整" in page.locator(".risk").inner_text()
    page.fill("#query", "sample")
    assert rows.count() == 1
    page.click("[data-level=critical]")
    assert page.is_visible("#empty")
    page.click("#reset")
    page.check("#attention")
    assert rows.count() == 1 and "partial.py" in rows.first.inner_text()
    page.click("#reset")
    page.click("#expand")
    assert page.locator("details[open]").count() == 2
    page.click("#expand")
    page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
    assert page.locator("details[open]").count() == 2
    page.evaluate("window.dispatchEvent(new Event('afterprint'))")
    assert page.locator("details[open]").count() == 0
    page.emulate_media(media="print")
    assert page.locator(".level:visible").count() == 4
    assert not page.is_visible("#filters")


def main():
    with tempfile.TemporaryDirectory() as temp, sync_playwright() as playwright:
        check_contracts(temp)
        target = Path(temp) / "review.html"

        def generate(after, *flags):
            result = subprocess.run(
                [
                    sys.executable,
                    ROOT / "main.py",
                    "compare",
                    EXAMPLE / "before.json",
                    after,
                    "--fail-on-new",
                    "high",
                    "-f",
                    "html",
                    "-o",
                    target,
                    *flags,
                ],
                cwd=temp,
                capture_output=True,
                timeout=30,
            )
            assert result.returncode == 11, result.stderr

        generate(EXAMPLE / "after.json")
        browser = playwright.chromium.launch(channel="chrome", headless=True)
        page = browser.new_page(offline=True)
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
        page.on(
            "request",
            lambda request: errors.append(request.url) if not request.url.startswith("file:") else None,
        )
        page.set_default_timeout(5000)
        page.goto(target.as_uri())
        rows = page.locator("#rows tr")
        assert rows.count() == 12
        for width in (320, 390, 740, 768, 980, 1024, 1360):
            page.set_viewport_size({"width": width, "height": 900})
            assert page.evaluate("document.body.scrollWidth <= window.innerWidth"), width
        page.click("#gate-filter")
        assert rows.count() == 2 and page.locator('tr[data-trigger="1"]').count() == 2
        page.click("#reset")
        page.locator('[data-filter="new"]').press("Enter")
        assert rows.count() == 2
        page.select_option("#level", "medium")
        page.fill("#query", "表格")
        assert rows.count() == 1
        page.click("#gate-filter")
        assert page.input_value("#query") == "表格" and page.input_value("#level") == "medium"
        page.click("#gate-filter")
        assert rows.count() == 1
        page.fill("#query", "no such row")
        assert page.is_visible("#empty") and rows.count() == 0
        page.click("#reset")
        page.check("#moved")
        assert rows.count() == 1 and "L16" in rows.inner_text() and "L23" in rows.inner_text()

        large = json.loads((EXAMPLE / "after.json").read_text(encoding="utf-8"))
        large["files"][0]["findings"].extend(
            {"rule": f"Sample {i}", "line": i, "severity": "medium"} for i in range(60)
        )
        large["total_findings"] += 60
        more = Path(temp) / "more.json"
        more.write_text(json.dumps(large), encoding="utf-8")
        generate(more)
        page.reload()
        page.click("#next")
        assert rows.count() == 25 and page.locator("#range").inner_text().startswith("26")
        page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
        assert rows.count() == 72
        page.evaluate("window.dispatchEvent(new Event('afterprint'))")
        assert rows.count() == 25
        page.click("#next")
        assert rows.count() == 22 and page.is_disabled("#next")
        page.click("#prev")
        assert rows.count() == 25

        # With scripts disabled all observations must still be readable.
        fallback = browser.new_page(java_script_enabled=False, offline=True)
        fallback.goto(target.as_uri())
        assert fallback.locator("#static-rows tr").count() == 72
        generate(more, "--summary-only")
        page.reload()
        assert rows.count() == 0 and not page.is_visible("#gate-filter")
        assert "src/account" not in page.content()
        check_scan_page(page, temp)
        assert not errors, errors
        browser.close()
        print("Offline UI passed: responsive layout, filters, paging, print, no JS and aggregate mode")


if __name__ == "__main__":
    main()
