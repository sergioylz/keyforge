"""Punto de entrada de la CLI de KeyForge.

Uso: python -m keyforge.cli <comando>

Comandos previstos (se van cerrando conforme avanza el desarrollo):
  read         Lee una tarjeta y muestra su tipo detectado
  attack       Recuperación de claves sector a sector (diccionario conocido;
               nested attack todavía pendiente, ver docs/estado.md)
  clone        Clona un dump recuperado a una magic card
  fleet-audit  Audita un lote de tarjetas buscando reutilización de claves
  harden       Securiza una tarjeta Classic propia (claves diversificadas)
  magic        Comprueba si una Classic tiene el UID regrabable (CUID)
  gui          Arranca la interfaz web local (lectura de tarjetas + apertura manual)
"""

from __future__ import annotations

import time

import click

from keyforge.attacks.orchestrator import attack_card
from keyforge.core.cardinfo import render_markdown, render_text
from keyforge.devices.factory import DEVICES, open_device
from keyforge.fleet.audit import audit_fleet

# Tiempo entre intentos de poll() mientras se espera a que se acerque
# una tarjeta (fleet-audit). No es un parámetro de protocolo, solo evita
# un bucle ocupado machacando el USB sin necesidad.
_POLL_RETRY_SECONDS = 0.3


@click.group()
@click.option(
    "--device",
    type=click.Choice(DEVICES),
    default=None,
    help="Lector: acr122u (por defecto), pm3 (Proxmark3) o sim (modo demo sin hardware). También KEYFORGE_DEVICE en el .env.",
)
def cli(device: str | None) -> None:
    """KeyForge — auditoría de tarjetas NFC de control de acceso."""
    import os

    from dotenv import load_dotenv

    load_dotenv()
    if device:
        os.environ["KEYFORGE_DEVICE"] = device


@cli.command()
@click.option("--report", is_flag=True, help="Guarda también el informe en Markdown (carpeta reports/).")
@click.option("--ai", "use_ai", is_flag=True, help="Añade al informe un resumen redactado por IA (requiere KEYFORGE_LLM_*).")
def read(report: bool, use_ai: bool) -> None:
    """Lee la tarjeta presente en el lector y muestra su ficha informativa."""
    if use_ai:
        from dotenv import load_dotenv

        load_dotenv()
    with open_device() as device:
        click.echo("Acerca una tarjeta al lector...")
        identity = device.poll()
        if identity is None:
            click.echo("No se detectó ninguna tarjeta.")
            return
        click.echo(f"UID:  {identity.uid}")
        click.echo(f"ATR:  {identity.atr}")
        click.echo(f"Tipo: {identity.card_type.label}")
        if identity.atqa or identity.sak:
            click.echo(f"ATQA: {identity.atqa or 'n/d'}  SAK: {identity.sak or 'n/d'}")
        if identity.magic:
            click.echo(f"Magic: {identity.magic}")
        if not identity.card_type.is_mifare_classic_family:
            click.echo("Nota: no es MIFARE Classic; el ataque de claves y el clonado solo aplican a esa familia.")
        click.echo("")
        click.echo(render_text(identity))
        if report:
            import os
            from pathlib import Path

            out_dir = Path(os.environ.get("KEYFORGE_REPORTS_DIR", "reports"))
            out_dir.mkdir(parents=True, exist_ok=True)
            out = out_dir / f"{identity.uid}.md"
            ai_summary = None
            if use_ai:
                from keyforge.ai.report import LLMError, summarize
                from keyforge.core.cardinfo import profile_for

                try:
                    ai_summary = summarize(profile_for(identity.card_type))
                except LLMError as exc:
                    click.echo(f"Resumen con IA no disponible: {exc}")
            out.write_text(render_markdown(identity, ai_summary=ai_summary), encoding="utf-8")
            click.echo(f"\nInforme guardado en {out}")


@cli.command()
@click.option(
    "--sectors",
    default=16,
    type=int,
    help="Número de sectores a auditar (16 en MIFARE Classic 1K, 40 en 4K)",
)
@click.option("--plan", "show_plan", is_flag=True, help="Muestra además el plan de remediación (reglas + IA si está configurada).")
def attack(sectors: int, show_plan: bool) -> None:
    """Lanza el ataque de recuperación de claves sobre la tarjeta presente.

    Hoy solo el diccionario de claves conocidas está implementado contra
    hardware real (ver docs/estado.md); el nested attack (Crypto1) sigue
    pendiente, así que un sector sin suerte con el diccionario queda
    marcado como "sin clave" en vez de interrumpir la auditoría completa
    — es el Plan B descrito en docs/plan.md, no un error.
    """
    with open_device() as device:
        click.echo("Acerca una tarjeta al lector...")
        identity = device.poll()
        if identity is None:
            click.echo("No se detectó ninguna tarjeta.")
            return

        click.echo(f"Tarjeta detectada: UID {identity.uid} ({identity.card_type.label})")
        if not identity.card_type.is_mifare_classic_family:
            click.echo("Esta tarjeta no es MIFARE Classic: el ataque de claves no aplica.")
            return
        if show_plan:
            from keyforge.clone import dump_card

            dump = dump_card(device, identity, total_sectors=sectors)
        else:
            dump = attack_card(device, identity, total_sectors=sectors)

        recovered = sum(1 for s in dump.sectors if s.complete)
        click.echo(f"Sectores con clave recuperada: {recovered}/{sectors}")
        for sector_keys in dump.sectors:
            if sector_keys.complete:
                clave = sector_keys.key_a or sector_keys.key_b
                click.echo(f"  Sector {sector_keys.sector}: {clave.hex()}")
            else:
                click.echo(
                    f"  Sector {sector_keys.sector}: sin clave "
                    "(diccionario agotado, nested attack pendiente)"
                )
        if show_plan:
            _print_plan([dump])


def _wait_for_card(device, exclude_uid: str | None = None, timeout: float = 60.0):
    """Espera a que haya una tarjeta (distinta de `exclude_uid`) sobre el lector."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        identity = device.poll()
        if identity is not None and identity.uid != exclude_uid:
            return identity
        time.sleep(_POLL_RETRY_SECONDS)
    return None


@cli.command()
@click.option("--sectors", default=16, type=int, help="Sectores a copiar (16 en 1K)")
@click.option("--block0", is_flag=True, help="Escribe también el bloque 0 (UID). Solo tarjetas magic.")
@click.option("--trailers", is_flag=True, help="Escribe también claves y bits de acceso (sector trailer). Delicado.")
def clone(sectors: int, block0: bool, trailers: bool) -> None:
    """Clona una tarjeta MIFARE Classic en otra, con un único lector.

    Pide la tarjeta ORIGEN, la vuelca (guardando el volcado en dumps/) y
    luego pide la tarjeta DESTINO. Por defecto no toca el bloque 0 ni los
    sector trailer (ver keyforge/clone.py).
    """
    import os

    from keyforge.clone import dump_card, save_dump, write_dump

    with open_device() as device:
        click.echo("Acerca la tarjeta ORIGEN al lector...")
        source = _wait_for_card(device)
        if source is None:
            click.echo("No se detectó ninguna tarjeta.")
            return
        click.echo(f"Origen: UID {source.uid}. Volcando...")
        dump = dump_card(device, source, total_sectors=sectors)

        out = save_dump(dump, os.environ.get("KEYFORGE_DUMPS_DIR", "dumps"))
        click.echo(f"  {len(dump.raw_blocks)} bloques leídos, guardados en {out}")

        click.echo("Retira la tarjeta origen y acerca la tarjeta DESTINO...")
        target = _wait_for_card(device, exclude_uid=source.uid)
        if target is None:
            click.echo("No se detectó la tarjeta destino.")
            return
        device.release_card()
        click.echo(f"Destino: UID {target.uid}. Escribiendo...")
        report = write_dump(device, dump, include_block0=block0, write_trailers=trailers)

        click.echo(f"  Bloques escritos: {len(report.written)}")
        for block, reason in report.skipped:
            click.echo(f"  Omitido bloque {block}: {reason}")
        for block, reason in report.failed:
            click.echo(f"  FALLO bloque {block}: {reason}")
        click.echo("Clonado completado." if report.ok else "Clonado con errores.")
        if not block0:
            click.echo("Nota: no se ha copiado el UID; la copia tiene otro UID. "
                       "Con una magic CUID como destino, usa --block0 para que sea idéntica.")


@cli.command()
@click.option("--uid", "new_uid", is_flag=True, help="Cambia también el UID (solo tarjetas magic).")
@click.option("--sectors", default=16, type=int, help="Sectores a reescribir (16 en 1K)")
@click.option("--yes", is_flag=True, help="No pedir confirmación.")
def randomize(new_uid: bool, sectors: int, yes: bool) -> None:
    """Reescribe con datos aleatorios una tarjeta de PRUEBAS (borra su contenido).

    No toca las claves ni los bits de acceso de los sectores. Útil para dejar
    limpia una copia hecha con `clone`."""
    from keyforge.clone import randomize_card

    with open_device() as device:
        click.echo("Acerca la tarjeta de pruebas al lector...")
        identity = _wait_for_card(device)
        if identity is None:
            click.echo("No se detectó ninguna tarjeta.")
            return
        if not identity.card_type.is_mifare_classic_family:
            click.echo("Esta tarjeta no es MIFARE Classic: no se modifica.")
            return
        if not yes and not click.confirm(
            f"Se borrará el contenido de la tarjeta {identity.uid}. ¿Continuar?"
        ):
            return
        device.release_card()
        report = randomize_card(device, new_uid=new_uid, total_sectors=sectors)
        click.echo(f"  Bloques reescritos: {len(report.written)}")
        for block, reason in report.failed:
            click.echo(f"  FALLO bloque {block}: {reason}")
        click.echo("Tarjeta reiniciada." if report.ok else "Reinicio con errores.")


@cli.command()
@click.option("--sectors", default=16, type=int, help="Sectores a analizar (16 en 1K)")
@click.option("--check-key", is_flag=True, help="DESFire: comprueba si la clave maestra es la de fábrica (intenta autenticarse con ella; solo tarjetas propias).")
def analyze(sectors: int, check_key: bool) -> None:
    """Analiza la seguridad de una tarjeta: en MIFARE Classic, bits de acceso
    de cada sector, contenido (MAD, NDEF, monederos) y riesgo de 0 a 100; en
    DESFire, inventario sin claves (generación, configuración, aplicaciones).

    Guarda el análisis en reports/analisis-<uid>.md."""
    import os
    from pathlib import Path

    from keyforge.clone import dump_card
    from keyforge.core.analysis import analyze_card, render_markdown as analysis_md

    with open_device() as device:
        click.echo("Acerca una tarjeta al lector...")
        identity = _wait_for_card(device)
        if identity is None:
            click.echo("No se detectó ninguna tarjeta.")
            return
        from keyforge.core.models import CardType

        if identity.card_type is CardType.ISO14443_4 and hasattr(device, "transceive"):
            from keyforge.core.desfire import NOT_DESFIRE_MESSAGE, DesfireError, inventory, render_markdown as desfire_md

            if check_key and not click.confirm(
                "Se intentará autenticar con la clave maestra de fábrica (no cambia nada en la tarjeta). "
                "Hazlo solo con tarjetas propias. ¿Continuar?"
            ):
                check_key = False
            click.echo(f"Tarjeta {identity.uid} con APDU: inventario DESFire...")
            device.release_card()
            try:
                info = inventory(device.transceive, identity.uid, check_default_key=check_key)
            except DesfireError:
                click.echo(NOT_DESFIRE_MESSAGE)
                return
            except RuntimeError as exc:
                click.echo(f"Error hablando con la tarjeta: {exc}")
                return
            markdown = desfire_md(info, identity.uid)
            from keyforge.core.desfire import default_key_short

            if default_key_short(info):
                click.echo(default_key_short(info) + " " + info.default_key_detail)
            _save_analysis(identity.uid, markdown)
            return
        if not identity.card_type.is_mifare_classic_family:
            click.echo(f"{identity.card_type.label}: este análisis cubre MIFARE Classic y DESFire.")
            return
        click.echo(f"Tarjeta {identity.uid}. Leyendo sectores (no la retires)...")
        if hasattr(device, "release_card"):
            device.release_card()
        dump = dump_card(device, identity, total_sectors=sectors)
    _save_analysis(identity.uid, analysis_md(analyze_card(dump)))


def _save_analysis(uid: str, markdown: str) -> None:
    import os
    from pathlib import Path

    click.echo(markdown)
    out_dir = Path(os.environ.get("KEYFORGE_REPORTS_DIR", "reports"))
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"analisis-{uid}.md"
    out.write_text(markdown, encoding="utf-8")
    click.echo(f"Análisis guardado en {out}")


@cli.command()
@click.option("--yes", is_flag=True, help="No pedir confirmación.")
def magic(yes: bool) -> None:
    """Comprueba si la tarjeta Classic tiene el UID regrabable (magic Gen 2 / CUID).

    Reescribe el bloque 0 con sus mismos 16 bytes: una tarjeta original lo
    rechaza y una CUID lo acepta, sin que la tarjeta cambie. En tarjetas FUID
    (bloque 0 escribible una sola vez) gasta esa escritura. Las magic Gen 1a
    solo se detectan con la Proxmark3."""
    from keyforge.core.magic import check_magic

    with open_device() as device:
        click.echo("Acerca la tarjeta al lector...")
        identity = _wait_for_card(device)
        if identity is None:
            click.echo("No se detectó ninguna tarjeta.")
            return
        if identity.magic:
            click.echo(f"El lector ya la identifica como magic: {identity.magic}")
            return
        if not yes and not click.confirm(
            f"Se reescribirá el bloque 0 de {identity.uid} con sus mismos bytes. ¿Continuar?"
        ):
            return
        device.release_card()
        result = check_magic(device, identity)
    click.echo(result.summary())
    click.echo(result.detail)


@cli.command()
@click.option("--restore", is_flag=True, help="Deshace la securización: claves de fábrica y permisos de transporte.")
@click.option("--sectors", default=16, type=int, help="Sectores a procesar (16 en 1K)")
@click.option("--yes", is_flag=True, help="No pedir confirmación.")
def harden(restore: bool, sectors: int, yes: bool) -> None:
    """Securiza una tarjeta MIFARE Classic PROPIA dentro de lo posible.

    Claves A y B diversificadas por tarjeta y sector (derivadas de
    KEYFORGE_MASTER_KEY) y bits de acceso de producción: A solo lee, solo B
    escribe y administra. No hace la tarjeta imposible de clonar (Crypto1 está
    roto), pero el diccionario deja de servir y romper una tarjeta no da las
    claves de las demás. Los datos no se tocan."""
    from keyforge.access import AccessController
    from keyforge.harden import HardenError, harden_card, master_key_from_env, restore_card, sync_access

    try:
        master = master_key_from_env()
    except HardenError as exc:
        raise click.ClickException(str(exc)) from exc
    with open_device() as device:
        click.echo("Acerca la tarjeta al lector...")
        identity = _wait_for_card(device)
        if identity is None:
            click.echo("No se detectó ninguna tarjeta.")
            return
        if not identity.card_type.is_mifare_classic_family:
            click.echo("Esta tarjeta no es MIFARE Classic: no se modifica.")
            return
        if identity.magic:
            click.echo(f"Aviso: es una tarjeta magic ({identity.magic}); su UID se puede regrabar y "
                       "algunas (Gen 1a) tienen una puerta trasera que ignora las claves.")
        action = "restaurar a fábrica" if restore else "securizar"
        if not yes and not click.confirm(
            f"Se van a {action} los trailers de la tarjeta {identity.uid}. "
            "Sin la clave maestra no se podrá deshacer. ¿Continuar?"
        ):
            return
        device.release_card()
        fn = restore_card if restore else harden_card
        report = fn(device, identity, master, total_sectors=sectors)
    click.echo(report.render_markdown())
    if sync_access(AccessController(), report, master, restored=restore):
        click.echo("Tarjeta registrada en el control de acceso: clave actualizada.")


@cli.command("llm-models")
def llm_models() -> None:
    """Lista los modelos que ofrece la API de IA con tu clave (KEYFORGE_LLM_API_KEY)."""
    from dotenv import load_dotenv

    import os

    from keyforge.ai.report import DEFAULT_BASE_URL, LLMError, list_models

    load_dotenv()
    key = os.environ.get("KEYFORGE_LLM_API_KEY", "").strip()
    base = os.environ.get("KEYFORGE_LLM_BASE_URL", "").strip() or DEFAULT_BASE_URL
    click.echo(f"URL base: {base}")
    click.echo(
        f"Clave: {'empieza por ' + repr(key[:4]) + ', ' + str(len(key)) + ' caracteres' if key else 'NO configurada'}"
    )
    try:
        names = list_models()
    except LLMError as exc:
        click.echo(f"No se pudo obtener la lista: {exc}")
        return
    click.echo("Modelos disponibles (copia uno en KEYFORGE_LLM_MODEL):")
    for name in names:
        click.echo(f"  {name}")


@cli.command("fleet-audit")
@click.option("--cards", default=2, type=int, help="Número de tarjetas a auditar en esta tanda")
@click.option(
    "--sectors",
    default=16,
    type=int,
    help="Número de sectores por tarjeta (16 en MIFARE Classic 1K, 40 en 4K)",
)
@click.option("--plan", "show_plan", is_flag=True, help="Muestra además el plan de remediación (reglas + IA si está configurada).")
@click.option("--html", "html_report", is_flag=True, help="Guarda además el informe completo en un HTML (implica --plan).")
def fleet_audit(cards: int, sectors: int, show_plan: bool, html_report: bool) -> None:
    """Audita varias tarjetas en secuencia y busca claves reutilizadas.

    Reutiliza `attack_card` tarjeta a tarjeta (mismo motor que el
    comando `attack`) y al final compara las claves recuperadas con
    `fleet.audit.audit_fleet`.
    """
    show_plan = show_plan or html_report
    dumps = []
    with open_device() as device:
        for i in range(cards):
            click.echo(f"Acerca la tarjeta {i + 1}/{cards} al lector...")
            identity = device.poll()
            while identity is None:
                time.sleep(_POLL_RETRY_SECONDS)
                identity = device.poll()

            click.echo(f"  UID {identity.uid} detectada, auditando...")
            if show_plan:
                from keyforge.clone import dump_card

                dumps.append(dump_card(device, identity, total_sectors=sectors))
            else:
                dumps.append(attack_card(device, identity, total_sectors=sectors))

            if i < cards - 1:
                click.echo("  Retira la tarjeta antes de acercar la siguiente.")

    result = audit_fleet(dumps)
    if result.has_reuse:
        click.echo("Claves reutilizadas entre tarjetas:")
        for key, uids in result.reused_keys.items():
            click.echo(f"  {key.hex()}: {', '.join(uids)}")
    else:
        click.echo("No se ha detectado reutilización de claves entre estas tarjetas.")
    if show_plan:
        _print_plan(dumps, html_report=html_report)


def _print_plan(dumps, html_report: bool = False) -> None:
    """Imprime el plan de remediación y lo guarda en reports/."""
    import os
    from datetime import datetime
    from pathlib import Path

    from keyforge.ai.strategy import plan, render_markdown

    click.echo("\nGenerando el plan de remediación...")
    markdown = render_markdown(plan(dumps))
    click.echo(markdown)
    out_dir = Path(os.environ.get("KEYFORGE_REPORTS_DIR", "reports"))
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"plan-{datetime.now().strftime('%Y%m%d-%H%M%S')}.md"
    out.write_text(markdown, encoding="utf-8")
    click.echo(f"Plan guardado en {out}")
    if html_report:
        from keyforge.access import AccessController
        from keyforge.devices.factory import device_name
        from keyforge.report_html import build_report

        access = AccessController()
        page = build_report(f"Auditoría de {len(dumps)} tarjetas", markdown, device=device_name(),
                            cards=access.cards(), log=access.log(50))
        html_out = out_dir / f"informe-{datetime.now().strftime('%Y%m%d-%H%M%S')}.html"
        html_out.write_text(page, encoding="utf-8")
        click.echo(f"Informe HTML guardado en {html_out}")


@cli.command("gui")
@click.option("--host", default="127.0.0.1", help="Host donde escuchar")
@click.option("--port", default=5000, type=int, help="Puerto donde escuchar")
def gui(host: str, port: int) -> None:
    """Arranca la interfaz web local (lectura de tarjetas + apertura manual).

    Fase de reconocimiento solamente: muestra UID/ATQA/SAK/tipo de la
    tarjeta detectada y permite abrir la cerradura manualmente. La
    autenticación por claves y el clonado no están aún implementados
    (ver docs/estado.md) — cuando lo estén, es aquí donde se engancha
    el flujo real de "autenticar → abrir solo si procede".
    """
    from dotenv import load_dotenv

    from keyforge.web.app import create_app

    load_dotenv()
    app = create_app()
    click.echo(f"KeyForge GUI en http://{host}:{port}  (Ctrl+C para parar)")
    app.run(host=host, port=port, debug=False)


if __name__ == "__main__":
    cli()
