"""Punto de entrada de la CLI de KeyForge.

Uso: python -m keyforge.cli <comando>

Comandos previstos (se van cerrando conforme avanza el desarrollo):
  read         Lee una tarjeta y muestra su tipo detectado
  attack       Lanza la recuperación de claves (diccionario + nested attack)
  clone        Clona un dump recuperado a una magic card
  fleet-audit  Audita un lote de tarjetas buscando reutilización de claves
  gui          Arranca la interfaz web local (lectura de tarjetas + apertura manual)
"""

from __future__ import annotations

import click

from keyforge.devices.acr122u import ACR122UDevice


@click.group()
def cli() -> None:
    """KeyForge — auditoría y clonado de tarjetas MIFARE Classic."""


@cli.command()
def read() -> None:
    """Lee la tarjeta presente en el lector y muestra su identidad."""
    with ACR122UDevice() as device:
        click.echo("Acerca una tarjeta al lector...")
        identity = device.poll()
        if identity is None:
            click.echo("No se detectó ninguna tarjeta.")
            return
        click.echo(f"UID:  {identity.uid}")
        click.echo(f"ATQA: {identity.atqa}")
        click.echo(f"SAK:  {identity.sak}")
        click.echo(f"Tipo: {identity.card_type.value}")


@cli.command()
@click.option("--target", default=None, help="Puerto del lector (si no, usa KEYFORGE_READER_PORT)")
def attack(target: str | None) -> None:
    """Lanza el ataque de recuperación de claves sobre la tarjeta presente."""
    click.echo("TODO: implementar orquestación del ataque")


@cli.command()
@click.option("--dump", required=True, help="Ruta al dump recuperado")
def clone(dump: str) -> None:
    """Clona un dump recuperado a una magic card."""
    click.echo(f"TODO: implementar clonado desde {dump}")


@cli.command("fleet-audit")
def fleet_audit() -> None:
    """Audita varias tarjetas en secuencia y busca claves reutilizadas."""
    click.echo("TODO: implementar bucle de auditoría de flota")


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
