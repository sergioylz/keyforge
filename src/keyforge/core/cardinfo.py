"""Fichas informativas por tipo de tarjeta: qué es, qué debilidades conocidas
tiene y qué debería hacer quien la usa para protegerse.

Es un catálogo DEFENSIVO y de alto nivel, basado en información pública
(documentación de los fabricantes y literatura académica citada en la
memoria de la asignatura). No contiene procedimientos de ataque: el objetivo
es que quien audita una tarjeta propia sepa qué riesgos tiene y cómo
mitigarlos. El catálogo se amplía añadiendo entradas a `_PROFILES`.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from keyforge.core.models import CardIdentity, CardType


@dataclass(frozen=True)
class Vulnerability:
    name: str
    description: str
    severity: str  # "alta" | "media" | "baja" | "informativa"


@dataclass(frozen=True)
class CardProfile:
    name: str
    summary: str
    typical_use: str
    memory: str
    security_level: str  # valoración global breve
    vulnerabilities: tuple[Vulnerability, ...] = field(default_factory=tuple)
    recommendations: tuple[str, ...] = field(default_factory=tuple)
    references: tuple[str, ...] = field(default_factory=tuple)


_CLASSIC_VULNS = (
    Vulnerability(
        "Cifrado propietario Crypto1 roto",
        "El cifrado de flujo de MIFARE Classic tiene debilidades criptográficas "
        "publicadas desde 2008; no se considera seguro frente a un atacante con "
        "acceso al lector o a la tarjeta.",
        "alta",
    ),
    Vulnerability(
        "Claves por defecto o reutilizadas",
        "Muchas instalaciones dejan las claves de fábrica o repiten la misma "
        "clave en varios sectores y tarjetas, de modo que auditar una sola tarjeta "
        "puede comprometer el resto del sistema.",
        "alta",
    ),
    Vulnerability(
        "Generador de números aleatorios débil",
        "Algunas variantes de la tarjeta usan un generador pseudoaleatorio "
        "predecible, lo que reduce aún más la protección del cifrado.",
        "media",
    ),
    Vulnerability(
        "Copia del contenido y del UID",
        "El contenido se puede duplicar y existen tarjetas \"magic\" que permiten "
        "escribir el UID. Un sistema que autoriza solo por UID, o solo por datos "
        "copiables, no distingue el original de la copia.",
        "alta",
    ),
)

_CLASSIC_RECS = (
    "Sustituir por tarjetas de generación más reciente (por ejemplo DESFire EV2/EV3 "
    "o MIFARE Plus en nivel de seguridad 3) cuando el sistema lo permita.",
    "Cambiar siempre las claves de fábrica y usar claves distintas por tarjeta "
    "(diversificación de claves a partir de una clave maestra).",
    "No autorizar el acceso solo por el UID: exigir una autenticación del lado del "
    "servidor o del lector con datos que no sean copiables.",
    "Auditar periódicamente la reutilización de claves entre tarjetas (función de "
    "auditoría de flota de KeyForge).",
    "Inventariar y retirar progresivamente las tarjetas Classic de las zonas de "
    "mayor riesgo.",
)

_PROFILES: dict[CardType, CardProfile] = {
    CardType.MIFARE_CLASSIC_1K: CardProfile(
        name="MIFARE Classic 1K",
        summary="Tarjeta sin contacto de 13,56 MHz (ISO 14443-A) con 16 sectores "
        "protegidos por dos claves (A y B) por sector.",
        typical_use="Control de acceso físico, transporte, fidelización y monederos "
        "de bajo valor.",
        memory="1 KB (64 bloques de 16 bytes en 16 sectores).",
        security_level="Baja: considerada obsoleta para aplicaciones de seguridad.",
        vulnerabilities=_CLASSIC_VULNS,
        recommendations=_CLASSIC_RECS,
        references=(
            "Garcia et al., \"Dismantling MIFARE Classic\" (ESORICS 2008)",
            "Teuwen, \"MIFARE Classic: exposing the static encrypted nonce variant\" (2024)",
            "Wouters y Carroll, \"Unsaflok\" (DEF CON 32)",
        ),
    ),
    CardType.MIFARE_CLASSIC_4K: CardProfile(
        name="MIFARE Classic 4K",
        summary="Variante de mayor capacidad de MIFARE Classic con 40 sectores "
        "y el mismo esquema de claves A/B.",
        typical_use="Las mismas aplicaciones que la 1K cuando hace falta más memoria.",
        memory="4 KB (sectores de 4 y de 16 bloques).",
        security_level="Baja: comparte las debilidades de la familia Classic.",
        vulnerabilities=_CLASSIC_VULNS,
        recommendations=_CLASSIC_RECS,
        references=(
            "Garcia et al., \"Dismantling MIFARE Classic\" (ESORICS 2008)",
        ),
    ),
    CardType.MIFARE_MINI: CardProfile(
        name="MIFARE Mini",
        summary="Versión reducida de la familia Classic, con 5 sectores.",
        typical_use="Aplicaciones sencillas y llaveros de acceso de baja capacidad.",
        memory="320 bytes.",
        security_level="Baja: misma tecnología de cifrado que MIFARE Classic.",
        vulnerabilities=_CLASSIC_VULNS,
        recommendations=_CLASSIC_RECS,
        references=("Garcia et al., \"Dismantling MIFARE Classic\" (ESORICS 2008)",),
    ),
    CardType.MIFARE_ULTRALIGHT: CardProfile(
        name="MIFARE Ultralight / NTAG",
        summary="Tags de bajo coste con memoria en páginas y, según el modelo, "
        "protección opcional por contraseña.",
        typical_use="Billetes de un solo uso, etiquetas NFC, identificación sencilla.",
        memory="Entre unas decenas de bytes y unos pocos KB, según el modelo.",
        security_level="Baja o muy baja: pensadas para uso de bajo valor.",
        vulnerabilities=(
            Vulnerability(
                "Sin autenticación en los modelos básicos",
                "Los modelos más sencillos se pueden leer, y a veces escribir, "
                "sin ninguna clave.",
                "alta",
            ),
            Vulnerability(
                "Identidad basada en el UID",
                "Si el sistema se fía solo del UID, una copia lo suplanta.",
                "alta",
            ),
            Vulnerability(
                "Protección por contraseña limitada",
                "Los modelos con contraseña ofrecen una protección sencilla que "
                "no equivale a una autenticación criptográfica fuerte.",
                "media",
            ),
        ),
        recommendations=(
            "No usarlas para control de acceso ni para valor económico.",
            "Activar la protección por contraseña y bloquear la memoria cuando el "
            "modelo lo permita.",
            "Validar siempre en el servidor, no confiar en el UID ni en el contenido.",
        ),
    ),
    CardType.ISO14443_4: CardProfile(
        name="ISO 14443-4 (DESFire u otra tarjeta con APDU)",
        summary="Tarjeta que se comunica con comandos ISO 7816 sobre radio. "
        "Puede ser una DESFire, una tarjeta de identidad o de pago; KeyForge "
        "no puede determinar el modelo exacto sin más pruebas.",
        typical_use="Control de acceso moderno, transporte, identificación y pago.",
        memory="Depende del modelo y de las aplicaciones cargadas.",
        security_level="Variable: normalmente alta en generaciones recientes, "
        "pero depende del modelo y de cómo esté configurada.",
        vulnerabilities=(
            Vulnerability(
                "Modelo y configuración desconocidos",
                "La seguridad real depende del modelo (por ejemplo, las primeras "
                "generaciones de DESFire son menos robustas que las actuales) y de "
                "cómo el sistema gestiona claves y autenticación.",
                "informativa",
            ),
        ),
        recommendations=(
            "Identificar el modelo exacto con el fabricante o con una herramienta "
            "específica antes de valorar su seguridad.",
            "Preferir generaciones actuales con AES y diversificación de claves.",
            "Revisar la gestión de claves del sistema completo, no solo la tarjeta.",
        ),
    ),
}

_UNKNOWN = CardProfile(
    name="Tarjeta no identificada",
    summary="KeyForge no reconoce este tipo de tarjeta con la información disponible.",
    typical_use="Desconocido.",
    memory="Desconocida.",
    security_level="No valorable con los datos actuales.",
    recommendations=(
        "Consultar la documentación del fabricante.",
        "Ampliar el catálogo de KeyForge con este tipo de tarjeta si se va a auditar.",
    ),
)


def profile_for(card_type: CardType) -> CardProfile:
    return _PROFILES.get(card_type, _UNKNOWN)


def render_text(identity: CardIdentity) -> str:
    """Ficha informativa en texto plano para la CLI."""
    p = profile_for(identity.card_type)
    lines = [
        f"=== Ficha: {p.name} ===",
        f"UID: {identity.uid}",
        f"Resumen: {p.summary}",
        f"Uso habitual: {p.typical_use}",
        f"Memoria: {p.memory}",
        f"Nivel de seguridad: {p.security_level}",
    ]
    if p.vulnerabilities:
        lines.append("Vulnerabilidades conocidas:")
        for v in p.vulnerabilities:
            lines.append(f"  - [{v.severity}] {v.name}: {v.description}")
    if p.recommendations:
        lines.append("Recomendaciones:")
        for r in p.recommendations:
            lines.append(f"  - {r}")
    return "\n".join(lines)


def render_markdown(
    identity: CardIdentity,
    extra_notes: list[str] | None = None,
    ai_summary: str | None = None,
) -> str:
    """Informe en Markdown de la tarjeta identificada (hito 6, versión sin LLM)."""
    p = profile_for(identity.card_type)
    out = [
        f"# Informe KeyForge: {p.name}",
        "",
        f"- **UID:** `{identity.uid}`",
        f"- **ATR:** `{identity.atr or 'n/d'}`",
        f"- **Tipo detectado:** {p.name}",
        "",
        "## Resumen",
        p.summary,
        "",
        f"**Uso habitual:** {p.typical_use}  ",
        f"**Memoria:** {p.memory}  ",
        f"**Nivel de seguridad:** {p.security_level}",
        "",
    ]
    if ai_summary:
        out += [
            "## Resumen redactado con IA",
            "",
            ai_summary,
            "",
            "_Texto generado por un modelo de lenguaje a partir del catálogo de KeyForge; "
            "revisar antes de usarlo._",
            "",
        ]
    if p.vulnerabilities:
        out += ["## Vulnerabilidades conocidas", ""]
        for v in p.vulnerabilities:
            out.append(f"- **{v.name}** ({v.severity}): {v.description}")
        out.append("")
    if p.recommendations:
        out += ["## Qué hacer", ""]
        out += [f"- {r}" for r in p.recommendations]
        out.append("")
    if extra_notes:
        out += ["## Notas de la auditoría", ""]
        out += [f"- {n}" for n in extra_notes]
        out.append("")
    if p.references:
        out += ["## Referencias", ""]
        out += [f"- {r}" for r in p.references]
        out.append("")
    return "\n".join(out)
