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

    non_policy = [
        path
        for path in templates
        if path.name not in {"policy.html", "policy_editor.html", "policy_review.html", "config_view.html", "config_edit.html", "fleet_config.html", "editor_runtime_review.html"}
    ]
    legacy = "\n".join(path.read_text(encoding="utf-8") for path in non_policy).lower()
    assert "hx-post" not in legacy
    assert "hx-put" not in legacy
    assert "hx-patch" not in legacy
    assert "hx-delete" not in legacy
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


def test_config_and_review_templates_are_local_and_never_disable_autoescaping() -> None:
    template_paths = [
        PANEL_DIR / "templates" / "config_view.html",
        PANEL_DIR / "templates" / "config_edit.html",
        PANEL_DIR / "templates" / "partials" / "policy_review.html",
        PANEL_DIR / "templates" / "partials" / "config_validation.html",
    ]
    for path in template_paths:
        text = path.read_text(encoding="utf-8")
        assert "|safe" not in text
        assert "http://" not in text
        assert "https://" not in text


def test_config_ui_has_no_native_browser_confirmation_primitives() -> None:
    text = (PANEL_DIR / "static" / "panel.js").read_text(encoding="utf-8")
    assert "confirm(" not in text
    assert "prompt(" not in text
    assert "alert(" not in text
    assert "data-config-dirty-dialog" in text
    assert "data-dirty-config" in text
    assert "data-dirty-policy" not in text


def test_host_detail_has_no_permanent_local_tab_navigation() -> None:
    detail = (PANEL_DIR / "templates" / "host_detail.html").read_text(encoding="utf-8")
    assert 'include "partials/host_nav.html"' not in detail
    assert "Back to Hosts" in detail
    assert 'id="lifecycle"' in detail
    assert 'id="decommission"' in detail


def test_dead_structured_policy_templates_are_retired_but_review_fragment_remains() -> None:
    assert not (PANEL_DIR / "templates" / "policy.html").exists()
    assert not (PANEL_DIR / "templates" / "partials" / "policy_editor.html").exists()
    assert not (PANEL_DIR / "templates" / "partials" / "host_nav.html").exists()
    review = (PANEL_DIR / "templates" / "partials" / "policy_review.html").read_text(encoding="utf-8")
    assert "Review policy changes" in review
    assert "High-risk expansion" in review
    assert "Apply policy" in review
    assert "Review rollback" in review


def test_high_risk_confirmation_defaults_focus_to_cancel() -> None:
    text = (PANEL_DIR / "templates" / "partials" / "policy_review.html").read_text(encoding="utf-8")
    assert 'data-initial-focus="cancel"' in text
    assert "High-risk expansion" in text
    assert "autofocus" in text


def test_config_page_has_app_owned_unsaved_changes_guard() -> None:
    page = (PANEL_DIR / "templates" / "config_edit.html").read_text(encoding="utf-8")
    script = (PANEL_DIR / "static" / "panel.js").read_text(encoding="utf-8")
    assert "data-config-dirty-dialog" in page
    assert "Keep editing" in page
    assert "Discard changes" in page
    assert "data-config-dirty-dialog" in script
    assert "data-config-discard" in script


def test_global_shell_is_host_centric_top_navigation() -> None:
    base = (PANEL_DIR / "templates" / "base.html").read_text(encoding="utf-8")
    assert 'class="topbar"' in base
    assert 'class="top-nav"' in base
    assert '>Hosts<' in base
    assert '>Activity<' in base
    assert '>Settings<' not in base
    assert 'class="sidebar"' not in base
    assert '>Dashboard<' not in base
    assert '>Jobs<' not in base
    assert '>Audit<' not in base
    assert '>Operations<' not in base


def test_v6_fleet_operator_surface_is_live_and_owner_gated() -> None:
    dashboard = (PANEL_DIR / "templates" / "partials" / "dashboard.html").read_text(encoding="utf-8")
    assert 'class="v6-command-center"' in dashboard
    assert "v6-host-list" in dashboard
    assert "v6-metric-grid" in dashboard
    assert "v6-storage-ring" in dashboard
    assert "hx-trigger=\"every 10s\"" in dashboard
    assert "request.query_params.get('host', '')" in dashboard
    assert "memory_used_percent" in dashboard
    assert "storage_used_percent" in dashboard
    assert "telemetry_label" in dashboard
    assert "release_short" in dashboard
    assert "policy_digest" not in dashboard
    assert "cpu_percent" not in dashboard  # allocation is NOT CPU utilization
    assert "owner_actions" in dashboard
    assert "nav_policy_features" in dashboard
    for label in ("View config", "Edit config", "Services", "Files", "Git"):
        assert label in dashboard
    assert '<details class="host-overflow"' in dashboard
    assert '<summary aria-label="More actions">…</summary>' in dashboard
    for label in ("Restart agent", "Update agent", "Revoke host"):
        assert label in dashboard


def test_activity_marks_truncated_output_explicitly() -> None:
    activity = (PANEL_DIR / "templates" / "partials" / "activity_list.html").read_text(encoding="utf-8")
    assert "row.truncated" in activity
    assert "Output truncated" in activity


def test_shell_does_not_invent_hub_health_and_uses_english_language() -> None:
    base = (PANEL_DIR / "templates" / "base.html").read_text(encoding="utf-8")
    assert '<html lang="en">' in base
    assert "status-dot-online" not in base
    assert 'aria-label="Hub status"' not in base


def test_host_cards_keep_truthful_telemetry_and_owner_gated_actions() -> None:
    dashboard = (PANEL_DIR / "templates" / "partials" / "dashboard.html").read_text(encoding="utf-8")
    assert "telemetry_label" in dashboard
    assert "telemetry_label" in dashboard
    assert "owner_actions" in dashboard
    assert "host.capabilities" in dashboard
    assert "lifecycle_update" in dashboard


def test_operations_js_filters_attested_service_actions() -> None:
    script = (PANEL_DIR / "static" / "panel.js").read_text(encoding="utf-8")
    assert "syncPolicyServiceActions" in script
    assert "data-policy-service-select" in script
    assert "data-policy-service-actions" in script


def test_host_scoped_surfaces_use_simple_workspace_header_without_tab_strip() -> None:
    templates = (
        PANEL_DIR / "templates" / "host_detail.html",
        PANEL_DIR / "templates" / "operations.html",
        PANEL_DIR / "templates" / "activity.html",
    )
    for template in templates:
        source = template.read_text(encoding="utf-8")
        assert "host-workspace-header" in source, template.name
        assert 'include "partials/host_nav.html"' not in source, template.name
        assert "Back to Hosts" in source, template.name


def test_config_editor_css_is_full_document_sized() -> None:
    css = (PANEL_DIR / "static" / "panel.css").read_text(encoding="utf-8")
    assert ".config-yaml" in css
    assert "min-height:" in css
    assert "width:100%" in css
    assert "font-family:" in css


def test_panel_css_defines_global_scrollbar_baseline() -> None:
    css = (PANEL_DIR / "static" / "panel.css").read_text(encoding="utf-8")
    assert "scrollbar-color:" in css
    assert "scrollbar-width:" in css
    assert "::-webkit-scrollbar" in css
    assert "@media (forced-colors: active)" in css


def test_resize_none_utility_overrides_legacy_operations_resize() -> None:
    css = (PANEL_DIR / "static" / "panel.css").read_text(encoding="utf-8")
    assert "textarea.resize-none{resize:none}" in css
    assert css.index("textarea.resize-none{resize:none}") > css.index(
        ".operations-fields textarea,.operations-payload textarea{resize:vertical"
    )


def test_canonical_config_template_is_one_yaml_surface_without_policy_tabs() -> None:
    page = (PANEL_DIR / "templates" / "config_edit.html").read_text(encoding="utf-8")
    assert page.count('name="desired_config_yaml"') == 1
    assert "data-config-form" in page
    assert "data-config-yaml" in page
    assert "data-config-dirty-dialog" in page
    assert "Save config" in page
    assert "Cancel" in page
    assert "policy-tabs" not in page
    assert 'include "partials/host_nav.html"' not in page


def test_panel_js_owns_generic_config_dirty_guard_and_inline_422_swap() -> None:
    script = (PANEL_DIR / "static" / "panel.js").read_text(encoding="utf-8")
    assert "data-config-form" in script
    assert "data-dirty-config" in script
    assert "data-config-dirty-dialog" in script
    assert "data-config-discard" in script
    assert "htmx:beforeSwap" in script
    assert "422" in script


def test_activity_is_one_chronological_operator_list_with_deferred_evidence() -> None:
    page = (PANEL_DIR / "templates" / "activity.html").read_text(encoding="utf-8")
    rows = (PANEL_DIR / "templates" / "partials" / "activity_list.html").read_text(encoding="utf-8")
    assert "summary-grid" not in page
    assert "kpi" not in page.lower()
    assert 'class="activity-primary"' in rows
    assert 'class="activity-evidence"' in rows
    assert "Source" in rows
    assert "Job" in rows
    assert "Correlation" in rows
    assert "row.actor" in rows
    assert "row.duration" in rows
    assert "row.host_name" in rows
    assert "row.operation" in rows


def test_host_overflow_targets_only_real_lifecycle_anchors() -> None:
    dashboard = (PANEL_DIR / "templates" / "partials" / "dashboard.html").read_text(encoding="utf-8")
    assert "#agent-restart" in dashboard
    assert "#lifecycle" in dashboard
    assert "#decommission" in dashboard


def test_host_scoped_surfaces_use_consistent_left_back_button() -> None:
    templates = (
        PANEL_DIR / "templates" / "host_detail.html",
        PANEL_DIR / "templates" / "operations.html",
        PANEL_DIR / "templates" / "activity.html",
        PANEL_DIR / "templates" / "config_view.html",
        PANEL_DIR / "templates" / "config_edit.html",
    )
    for template in templates:
        source = template.read_text(encoding="utf-8")
        assert 'class="host-workspace-back button-link button-link-muted"' in source, template.name
        assert source.index("host-workspace-back") < source.index("<h1"), template.name


def test_header_specialist_menu_opens_downward_and_is_named_advanced() -> None:
    operations = (PANEL_DIR / "templates" / "operations.html").read_text(encoding="utf-8")
    css = (PANEL_DIR / "static" / "panel.css").read_text(encoding="utf-8")

    assert '<details class="host-overflow host-overflow-down">' in operations
    assert '<summary aria-label="Advanced specialist tools">Advanced</summary>' in operations
    assert ".host-overflow-down .host-overflow-menu" in css
    assert ".host-overflow-down>summary{padding:0 10px;white-space:nowrap}" in css
    assert "top:calc(100% + 7px)" in css
    assert "bottom:auto" in css


def test_v6_specialist_navigation_requires_trusted_policy_not_raw_agent_claims() -> None:
    base = (PANEL_DIR / "templates" / "base.html").read_text(encoding="utf-8")
    dashboard = (PANEL_DIR / "templates" / "partials" / "dashboard.html").read_text(encoding="utf-8")
    detail = (PANEL_DIR / "templates" / "host_detail.html").read_text(encoding="utf-8")
    assert "/services" not in base and "/git" not in base
    for feature in ("services", "files", "git"):
        assert f"'{feature}' in nav_policy_features" in dashboard
        assert f"'{feature}' in nav_policy_features" in detail
    assert "operations_enabled" in dashboard and "operations_enabled" in detail
    assert "owner_actions" in dashboard

    activity = (PANEL_DIR / "templates" / "activity.html").read_text(encoding="utf-8")
    assert 'class="filters"' in activity
    assert "novalidate" in activity


def test_v6_host_detail_title_and_layout_containers_are_well_formed() -> None:
    source = (PANEL_DIR / "templates" / "host_detail.html").read_text(encoding="utf-8")
    title = source.split("{% block title %}", 1)[1].split("{% endblock %}", 1)[0]
    assert "<" not in title, "Page title must not contain stray HTML close tags"
    content = source.split("{% block content %}", 1)[1].rsplit("{% endblock %}", 1)[0]
    assert content.count('<div class="v6-host-page">') == 1
    assert content.count('<div class="v6-host-main">') == 1
    assert content.rstrip().endswith("</div>\n</div>"), "Close both v6 layout containers inside content"


def test_v62_host_detail_and_config_are_one_coherent_host_flow() -> None:
    detail = (PANEL_DIR / "templates" / "host_detail.html").read_text(encoding="utf-8")
    readonly = (PANEL_DIR / "templates" / "config_view.html").read_text(encoding="utf-8")
    editor = (PANEL_DIR / "templates" / "config_edit.html").read_text(encoding="utf-8")
    metrics = (PANEL_DIR / "templates" / "partials" / "host_jobs.html").read_text(encoding="utf-8")
    css = (PANEL_DIR / "static" / "panel-v6.css").read_text(encoding="utf-8")
    assert "Host navigation" in detail
    assert "Host workspace" not in detail
    assert 'class="v6-admin-actions"' in detail
    assert 'aria-label="Host administration"' in detail
    assert 'class="v6-storage-ring"' not in metrics
    assert 'class="resource-progress v6-storage-progress"' in metrics
    for source in (readonly, editor):
        assert 'class="config-header v6-config-header"' in source
        assert 'class="host-workspace-back button-link button-link-muted"' in source
        assert 'href="{{ panel_base }}/hosts/{{ snapshot.host_id }}"' in source
    assert ".v6-config-header .button-link" in css
    assert ".v6-admin-actions" in css


def test_v63_selected_host_details_are_embedded_in_fleet_view() -> None:
    template = (PANEL_DIR / "templates" / "partials" / "dashboard.html").read_text(encoding="utf-8")
    routes = (PANEL_DIR / "routes.py").read_text(encoding="utf-8")
    assert 'selected_detail' in routes
    assert 'view=selected_detail' in template
    assert 'embedded=True' in template
    assert 'Quick access' not in template
    assert '<h3>Host details</h3>' not in template
    assert 'href="#host-details"' not in template
    assert 'class="v6-ring-progress"' in template
    assert 'stroke-dasharray="{{ host.memory_used_percent }} 100"' in template
    assert 'stroke-dasharray="{{ host.storage_used_percent }} 100"' in template
    assert 'View config' in template and 'Edit config' in template
    assert 'v6-storage-ring' in template and 'v6-memory-ring' in template
    assert 'v6-usage-high' in template and 'v6-usage-critical' in template
    assert 'v6-processor-tiles' not in template


def test_v63_embedded_host_detail_skips_duplicate_metrics() -> None:
    template = (PANEL_DIR / "templates" / "partials" / "host_jobs.html").read_text(encoding="utf-8")
    assert '{% if not embedded|default(false) %}' in template
    assert 'host-overview-grid' in template
    assert 'recent-activity-card' in template


def test_s8_fleet_panels_use_single_editor_and_review_dialog() -> None:
    dashboard = (PANEL_DIR / "templates" / "dashboard.html").read_text(encoding="utf-8")
    fleet = (PANEL_DIR / "templates" / "partials" / "fleet_config.html").read_text(encoding="utf-8")
    editor = (PANEL_DIR / "templates" / "config_edit.html").read_text(encoding="utf-8")
    runtime = (PANEL_DIR / "templates" / "partials" / "editor_runtime_review.html").read_text(encoding="utf-8")
    policy = (PANEL_DIR / "templates" / "partials" / "policy_review.html").read_text(encoding="utf-8")
    css = (PANEL_DIR / "static" / "panel-v6.css").read_text(encoding="utf-8")
    assert '<details class="v6-fleet-rollout" id="fleet-update"' in dashboard
    assert "{% if fleet_running %} open{% endif %}" in dashboard
    assert 'name="confirmation"' in dashboard and 'name="fleet_csrf_token"' in dashboard
    assert 'class="v6-fleet-facts"' in fleet
    assert 'name="overrides_yaml"' not in fleet and 'name="desired_config_yaml"' not in fleet
    assert editor.count('name="desired_config_yaml"') == 1
    assert 'name="editor_profile"' in editor and 'data-editor-current' in editor
    assert '/config/runtime/review' in editor and '/config/save' not in editor
    assert 'name="editor_token"' in runtime and 'name="editor_token"' in policy
    assert 'Confirm &amp; Apply' in runtime and 'Confirm &amp; Apply' in policy
    assert '.policy-dialog.v6-editor-review' in css
    assert '.v6-fleet-facts {grid-template-columns:repeat(2,minmax(0,1fr))}' in css
