"""Informe de auditoría en un único HTML autocontenido, listo para imprimir a PDF.

Junta lo que KeyForge genera por separado (resumen de la flota, hallazgos,
plan con IA, análisis por tarjeta) con el estado del control de acceso
(empleados y registro de accesos). El HTML no carga nada de fuera: se puede
enviar por correo o archivar tal cual.

Todo el texto pasa por `html.escape`: los datos de las tarjetas o la salida
del LLM nunca se interpretan como HTML.
"""

from __future__ import annotations

import html
import re
from datetime import datetime

_INLINE = re.compile(r"(\*\*[^*]+\*\*|`[^`]+`|_[^_]+_|\*[^*\s][^*]*\*)")


def _inline(text: str) -> str:
    out = []
    for part in _INLINE.split(text):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            out.append(f"<strong>{html.escape(part[2:-2])}</strong>")
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            out.append(f"<code>{html.escape(part[1:-1])}</code>")
        elif len(part) > 2 and part[0] == part[-1] and part[0] in "_*":
            out.append(f"<em>{html.escape(part[1:-1])}</em>")
        else:
            out.append(html.escape(part))
    return "".join(out)


def markdown_to_html(md: str) -> str:
    """Conversor mínimo para el Markdown que genera KeyForge: títulos,
    listas, párrafos, negrita, cursiva y código."""
    out: list[str] = []
    in_list = False
    for raw in md.splitlines():
        line = raw.rstrip()
        if line.startswith("- ") or line.startswith("* "):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{_inline(line[2:])}</li>")
            continue
        if in_list:
            out.append("</ul>")
            in_list = False
        if not line.strip():
            continue
        level = len(line) - len(line.lstrip("#"))
        if 1 <= level <= 3 and line[level:level + 1] == " ":
            tag = f"h{level + 1}"  # el h1 es el título del informe
            out.append(f"<{tag}>{_inline(line[level + 1:])}</{tag}>")
        else:
            out.append(f"<p>{_inline(line)}</p>")
    if in_list:
        out.append("</ul>")
    return "\n".join(out)


_CSS = """
:root { --ink:#14211A; --muted:#4A5D51; --line:#D3DED6; --accent:#0A7A45; --warn:#9A5B00; --bg:#FAFCFA; }
* { box-sizing:border-box; }
body { margin:0; background:var(--bg); color:var(--ink); font:16px/1.6 "IBM Plex Sans", "Segoe UI", Arial, sans-serif; }
main { max-width:880px; margin:0 auto; padding:48px 24px 64px; }
header { border-bottom:3px solid var(--accent); padding-bottom:20px; margin-bottom:28px; }
.brand { font:700 14px/1 "JetBrains Mono", Consolas, monospace; letter-spacing:.12em; text-transform:uppercase; color:var(--accent); }
h1 { font:700 34px/1.2 "JetBrains Mono", Consolas, monospace; margin:10px 0 8px; }
h2 { font:700 22px/1.3 "JetBrains Mono", Consolas, monospace; margin:36px 0 10px; padding-top:12px; border-top:1px solid var(--line); }
h3 { font:700 18px/1.3 "JetBrains Mono", Consolas, monospace; margin:24px 0 8px; }
h4 { font-size:16px; margin:18px 0 6px; color:var(--accent); }
.meta { color:var(--muted); font-size:14px; display:flex; flex-wrap:wrap; gap:6px 18px; }
ul { padding-left:22px; } li { margin:4px 0; }
code { font-family:"JetBrains Mono", Consolas, monospace; font-size:.9em; background:#EAF1EC; padding:1px 5px; border-radius:4px; overflow-wrap:anywhere; }
table { width:100%; border-collapse:collapse; font-size:14px; margin:8px 0 16px; }
th, td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--line); vertical-align:top; }
th { background:#EAF1EC; }
.sus { color:var(--warn); font-weight:600; }
.note { color:var(--muted); font-size:13px; margin-top:40px; border-top:1px solid var(--line); padding-top:12px; }
@media print { body { background:#fff; } main { padding:0; } h2 { break-after:avoid; } li, tr { break-inside:avoid; } }
"""


def _access_section(cards: list[dict], log: list[dict]) -> str:
    if not cards and not log:
        return ""
    rows = []
    for c in cards:
        flags = []
        if not c.get("check_uid", True):
            flags.append("solo secreto")
        if c.get("rolling"):
            uses = c.get("uses", 0)
            flags.append(f"secreto rotatorio ({uses} {'uso' if uses == 1 else 'usos'})")
        rows.append(
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>".format(
                html.escape(c["holder"]), html.escape(c["uid"]),
                "puede abrir" if c.get("allowed", True) else "bloqueada",
                html.escape(", ".join(flags) or "—"),
            )
        )
    out = ["<h2>Control de acceso</h2>", "<h3>Tarjetas registradas</h3>"]
    out.append(
        "<table><tr><th>Titular</th><th>UID</th><th>Permiso</th><th>Opciones</th></tr>"
        + "".join(rows) + "</table>" if rows else "<p>Ninguna tarjeta registrada.</p>"
    )
    if log:
        out.append("<h3>Registro de accesos (más recientes primero)</h3>")
        lrows = []
        for e in log:
            cls = ' class="sus"' if e.get("suspicious") else ""
            lrows.append(
                "<tr{}><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                    cls, html.escape(e.get("time", "").replace("T", " ")),
                    "concedido" if e.get("granted") else "denegado",
                    html.escape(e.get("holder") or e.get("uid", "")),
                    html.escape(e.get("reason", "")),
                )
            )
        out.append("<table><tr><th>Hora</th><th>Resultado</th><th>Titular o UID</th><th>Motivo</th></tr>"
                   + "".join(lrows) + "</table>")
    return "\n".join(out)


def build_report(
    title: str,
    body_markdown: str,
    *,
    device: str = "",
    cards: list[dict] | None = None,
    log: list[dict] | None = None,
    now: datetime | None = None,
) -> str:
    now = now or datetime.now()
    body = markdown_to_html(body_markdown)
    access = _access_section(cards or [], log or [])
    meta = [f"Fecha: {now.strftime('%d/%m/%Y %H:%M')}"]
    if device:
        meta.append(f"Lector: {device}")
    meta.append("Generado por KeyForge")
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{html.escape(title)}</title><style>{_CSS}</style></head>
<body><main>
<header><p class="brand">KeyForge · Informe de auditoría</p><h1>{html.escape(title)}</h1>
<div class="meta">{"".join(f"<span>{html.escape(m)}</span>" for m in meta)}</div></header>
{body}
{access}
<p class="note">Auditoría realizada sobre tarjetas y sistemas propios o con autorización. Los textos marcados como generados por IA deben revisarse antes de usarlos. Este informe contiene UID y detalles de configuración: trátalo como confidencial.</p>
</main></body></html>
"""
