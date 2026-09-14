from __future__ import annotations

from pathlib import Path
import tomllib


ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"
PANEL_DIR = ROOT / "hub" / "sentinel_bs_hub" / "panel"


def test_panel_rendering_dependency_and_package_data_are_declared():
    config = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    dependencies = config["project"]["dependencies"]
    assert any(item.startswith("Jinja2") for item in dependencies)

    package_data = config["tool"]["setuptools"]["package-data"]["sentinel_bs_hub"]
    assert "panel/templates/*.html" in package_data
    assert "panel/templates/partials/*.html" in package_data
    assert "panel/static/*" in package_data


def test_htmx_is_vendored_locally():
    asset = PANEL_DIR / "static" / "htmx.min.js"
    assert asset.is_file()
    content = asset.read_text(encoding="utf-8")
    assert "htmx" in content.lower()
    assert len(content) > 10_000


def test_templates_use_only_local_assets_and_safe_rendering():
    templates = list((PANEL_DIR / "templates").rglob("*.html"))
    assert templates
    combined = "\n".join(path.read_text(encoding="utf-8") for path in templates)
    lowered = combined.lower()
    assert "https://" not in lowered
    assert "http://" not in lowered
    assert "|safe" not in combined
    assert "hx-post" not in lowered
    assert "hx-put" not in lowered
    assert "hx-patch" not in lowered
    assert "hx-delete" not in lowered
    assert "hx-get" in lowered
    base_template = (PANEL_DIR / "templates" / "base.html").read_text(encoding="utf-8")
    assert "htmx.min.js" in base_template
    assert "panel.css" in base_template
    assert "panel.js" in base_template
    assert "static" in base_template


def test_panel_js_has_non_modal_refresh_failure_indicator():
    script = (PANEL_DIR / "static" / "panel.js").read_text(encoding="utf-8")
    assert "htmx:responseError" in script
    assert ".refresh-warning" in script
