"""Self-contained visual reports from live multimodal benchmark runs."""

from aegismark.report.html_dashboard import generate_html_report
from aegismark.report.junit import render_audit_junit
from aegismark.report.sarif import render_audit_sarif

__all__ = ["generate_html_report", "render_audit_sarif", "render_audit_junit"]
