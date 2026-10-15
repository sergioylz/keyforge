"""GUI web local de KeyForge — fase de demo mínima.

Deliberadamente limitada a lo que hoy funciona de verdad contra
hardware real: detectar una tarjeta (UID/ATQA/SAK/tipo) y abrir la
cerradura manualmente. No incluye autenticación ni clonado porque esas
piezas (`authenticate()`/`read_block()`/`write_block()` y el módulo de
ataque) todavía no están implementadas — ver docs/estado.md. Cuando
esas piezas existan, esta misma GUI es donde se engancha el flujo real
de "autenticar → abrir solo si la tarjeta es la correcta".

Arquitectura: Flask sirviendo una página que hace polling a /api/status
cada segundo (más simple que WebSockets para el alcance de esta
entrega, y suficiente — no hace falta tiempo real estricto para una
demo). Un hilo en segundo plano mantiene la conexión con el lector
abierta y hace polling continuo del hardware, evitando así el problema
de reconexión del ACR122U documentado en estado.md (que solo aparece
al abrir/cerrar la conexión repetidamente, no al mantenerla abierta).
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field

from flask import Flask, jsonify, render_template

from keyforge.devices.acr122u import ACR122UDevice
from keyforge.devices.lock import PhysicalLock

POLL_INTERVAL_SECONDS = 0.4
CARD_PRESENCE_GRACE_SECONDS = 1.5


@dataclass
class AppState:
    lock: threading.Lock = field(default_factory=threading.Lock)

    reader_connected: bool = False
    reader_error: str | None = None

    lock_device_connected: bool = False
    lock_device_error: str | None = None

    card: dict | None = None
    card_last_seen: float = 0.0

    last_open_ok: bool | None = None
    last_open_message: str | None = None


def _poll_reader_loop(device: ACR122UDevice, state: AppState, stop_event: threading.Event) -> None:
    while not stop_event.is_set():
        try:
            identity = device.poll()
        except Exception as exc:  # noqa: BLE001 - un fallo de hardware no debe tumbar el hilo
            with state.lock:
                state.reader_connected = False
                state.reader_error = str(exc)
            time.sleep(POLL_INTERVAL_SECONDS)
            continue

        with state.lock:
            state.reader_connected = True
            state.reader_error = None
            if identity is not None:
                state.card = {
                    "uid": identity.uid,
                    "atqa": identity.atqa,
                    "sak": identity.sak,
                    "card_type": identity.card_type.value,
                }
                state.card_last_seen = time.monotonic()

        time.sleep(POLL_INTERVAL_SECONDS)


def create_app() -> Flask:
    app = Flask(__name__)
    state = AppState()

    # --- Lector: se conecta una única vez al arrancar la app, y se deja
    # abierto para siempre (polling en bucle dentro de esa conexión) ---
    # esto es justo lo que evita el bug de reconexión del ACR122U.
    reader = ACR122UDevice()
    try:
        reader.connect()
        state.reader_connected = True
        stop_event = threading.Event()
        poll_thread = threading.Thread(
            target=_poll_reader_loop, args=(reader, state, stop_event), daemon=True
        )
        poll_thread.start()
    except Exception as exc:  # noqa: BLE001
        state.reader_connected = False
        state.reader_error = str(exc)

    # --- Cerradura: opcional, solo si hay puerto configurado ---
    lock_port = os.environ.get("KEYFORGE_LOCK_PORT", "").strip()
    lock_device: PhysicalLock | None = None
    if lock_port:
        try:
            lock_device = PhysicalLock(port=lock_port)
            lock_device.setup()
            state.lock_device_connected = True
        except Exception as exc:  # noqa: BLE001
            state.lock_device_connected = False
            state.lock_device_error = str(exc)
    else:
        state.lock_device_error = "KEYFORGE_LOCK_PORT no configurado (ver config/.env.example)"

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/status")
    def api_status():
        with state.lock:
            card_present = (
                state.card is not None
                and (time.monotonic() - state.card_last_seen) < CARD_PRESENCE_GRACE_SECONDS
            )
            return jsonify(
                {
                    "reader": {
                        "connected": state.reader_connected,
                        "error": state.reader_error,
                    },
                    "lock": {
                        "connected": state.lock_device_connected,
                        "error": state.lock_device_error,
                    },
                    "card_present": card_present,
                    "card": state.card if card_present else None,
                    "last_open": {
                        "ok": state.last_open_ok,
                        "message": state.last_open_message,
                    },
                }
            )

    @app.route("/api/open", methods=["POST"])
    def api_open():
        if lock_device is None or not state.lock_device_connected:
            return jsonify({"ok": False, "message": "La cerradura no está conectada."}), 400

        try:
            confirmed = lock_device.open_lock()
        except Exception as exc:  # noqa: BLE001
            with state.lock:
                state.last_open_ok = False
                state.last_open_message = str(exc)
            return jsonify({"ok": False, "message": str(exc)}), 500

        with state.lock:
            state.last_open_ok = confirmed
            state.last_open_message = (
                "Pulso enviado y confirmado por el Arduino."
                if confirmed
                else "Se envió el comando pero el Arduino no confirmó el pulso."
            )

        return jsonify({"ok": confirmed, "message": state.last_open_message})

    return app
