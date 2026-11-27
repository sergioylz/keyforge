from datetime import datetime

from keyforge.report_html import build_report, markdown_to_html


def test_markdown_basics():
    out = markdown_to_html("## Título\n\n- **uno** y `dos`\n- _tres_\n\nTexto")
    assert "<h3>Título</h3>" in out
    assert "<li><strong>uno</strong> y <code>dos</code></li>" in out
    assert "<em>tres</em>" in out and "<p>Texto</p>" in out


def test_everything_is_escaped():
    out = build_report(
        "<b>x</b>",
        "- <script>alert(1)</script>",
        cards=[{"uid": "01", "holder": "<img src=x>", "allowed": True}],
        log=[{"time": "2026-11-27T10:00:00", "granted": False, "suspicious": True,
              "holder": "Ana", "reason": "<i>copia</i>"}],
        now=datetime(2026, 11, 27, 10, 0),
    )
    assert "<script>" not in out and "<img" not in out and "<i>copia" not in out
    assert "&lt;script&gt;" in out
    assert 'class="sus"' in out and "27/11/2026 10:00" in out


def test_access_section_optional():
    out = build_report("t", "texto")
    assert "Control de acceso" not in out
