from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def test_built_wheel_contains_panel_templates_and_static_assets(tmp_path) -> None:
    builder = shutil.which("python3")
    assert builder is not None
    subprocess.run(
        [builder, "-c", "import setuptools.build_meta"],
        check=True,
        capture_output=True,
        text=True,
    )

    source = tmp_path / "source"
    shutil.copytree(
        ROOT,
        source,
        ignore=shutil.ignore_patterns(
            ".git", ".venv", "__pycache__", "*.pyc", ".pytest_cache",
            "build", "dist", "*.egg-info",
        ),
    )

    wheel_dir = tmp_path / "wheelhouse"
    wheel_dir.mkdir()
    subprocess.run(
        [
            builder,
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--no-build-isolation",
            "--wheel-dir",
            str(wheel_dir),
            str(source),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    wheels = list(wheel_dir.glob("sentinel_bs-*.whl"))
    assert len(wheels) == 1

    with zipfile.ZipFile(wheels[0]) as wheel:
        names = set(wheel.namelist())

    required = {
        "sentinel_bs_hub/panel/templates/base.html",
        "sentinel_bs_hub/panel/templates/dashboard.html",
        "sentinel_bs_hub/panel/templates/host_detail.html",
        "sentinel_bs_hub/panel/templates/jobs.html",
        "sentinel_bs_hub/panel/templates/audit.html",
        "sentinel_bs_hub/panel/templates/operations.html",
        "sentinel_bs_hub/panel/templates/partials/jobs_table.html",
        "sentinel_bs_hub/panel/templates/partials/audit_table.html",
        "sentinel_bs_hub/panel/templates/partials/operation_job.html",
        "sentinel_bs_hub/panel/templates/partials/editor_runtime_review.html",
        "sentinel_bs_hub/panel/static/panel-v6.css",
        "sentinel_bs_hub/panel/static/htmx.min.js",
        "sentinel_bs_hub/panel/static/panel.css",
        "sentinel_bs_hub/panel/static/panel.js",
    }
    assert required <= names


def test_release_constraints_pin_panel_rendering_dependencies() -> None:
    constraints = (ROOT / "deploy" / "release-constraints.txt").read_text(encoding="utf-8")
    assert "Jinja2==3.1.6\n" in constraints
    assert "MarkupSafe==3.0.3\n" in constraints


def test_panel_css_scopes_semantic_status_backgrounds_to_status_components() -> None:
    css = (ROOT / "hub" / "sentinel_bs_hub" / "panel" / "static" / "panel.css").read_text(encoding="utf-8")

    assert ".status-online,.status-success{" not in css
    assert ".status-pill.status-online" in css
    assert ".status-dot.status-online" in css
