"""GUI web local de KeyForge: control de acceso de la demo.

Qué hace:
- Muestra en vivo la tarjeta presente en el lector (UID, tipo, ATR).
- Permite asignar UNA tarjeta a la cerradura (`keyforge.access`). Con una
  tarjeta asignada no se puede asignar otra hasta quitar la asignación.
- Cuando aparece una tarjeta y hay una asignada, verifica el UID y la
  autenticación del sector y abre la cerradura solo si pasa.

Arquitectura: Flask + polling de la página a /api/status cada segundo.
Un hilo en segundo plano hace polling del lector; todo acceso al lector
(polling, asignar, verificar) se serializa con `device_lock`, porque el
lector no admite operaciones concurrentes.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field

from flask import Flask, jsonify, render_template, request

from keyforge.access import (
    AccessController,
    AlreadyAssignedError,
    AssignmentError,
)
from keyforge.devices.acr122u import ACR122UDevice
from keyforge.devices.lock import PhysicalLock

POLL_INTERVAL_SECONDS = 0.4
CARD_PRESENCE_GRACE_SECONDS = 1.5
# Sondeos seguidos sin tarjeta para considerar que se retiró y volver a
# "armar" la verificación (evita reabrir si el sondeo parpadea).
ABSENT_POLLS_TO_REARM = 2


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

    last_access: dict | None = None  # {"granted", "reason", "uid", "opened"}


def create_app() -> Flask:
    app = Flask(__name__)
    state = AppState()
    access = AccessController()
    device_lock = threading.RLock()  # serializa todo acceso al lector
    lock_io = threading.Lock()  # serializa los comandos al Arduino

    # --- Lector: una única conexión durante toda la vida de la app ---
    reader = ACR122UDevice()
    reader_ok = False
    try:
        reader.connect()
        reader_ok = True
        state.reader_connected = True
    except Exception as exc:  # noqa: BLE001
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
            state.lock_device_error = str(exc)
    else:
        state.lock_device_error = "KEYFORGE_LOCK_PORT no configurado (ver config/.env.example)"

    def pulse_lock() -> tuple[bool, str]:
        if lock_device is None or not state.lock_device_connected:
            return False, "La cerradura no está conectada."
        try:
            with lock_io:
                confirmed = lock_device.open_lock()
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)
        return confirmed, (
            "Pulso enviado y confirmado por el Arduino."
            if confirmed
            else "Se envió el comando pero el Arduino no confirmó el pulso."
        )

    def handle_new_card(identity) -> None:
        """Se ejecuta una vez cada vez que una tarjeta entra en el campo."""
        reader.release_card()
        if not access.is_assigned:
            return
        decision = access.verify(reader, identity)
        opened = False
        message = decision.reason
        if decision.granted:
            opened, open_msg = pulse_lock()
            message = f"{decision.reason} {open_msg}"
        with state.lock:
            state.last_access = {
                "granted": decision.granted,
                "opened": opened,
                "reason": message,
                "uid": identity.uid,
            }

    def poll_loop() -> None:
        armed = True
        absent = 0
        while True:
            try:
                with device_lock:
                    identity = reader.poll()
                    if identity is not None and armed:
                        armed = False
                        handle_new_card(identity)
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
                        "atr": identity.atr,
                        "card_type": identity.card_type.value,
                    }
                    state.card_last_seen = time.monotonic()

            if identity is None:
                absent += 1
                if absent >= ABSENT_POLLS_TO_REARM:
                    armed = True
            else:
                absent = 0
            time.sleep(POLL_INTERVAL_SECONDS)

    if reader_ok:
        threading.Thread(target=poll_loop, daemon=True).start()

    # --- Rutas ---

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/status")
    def api_status():
        assigned_uid = access.assigned_uid
        with state.lock:
            card_present = (
                state.card is not None
                and (time.monotonic() - state.card_last_seen) < CARD_PRESENCE_GRACE_SECONDS
            )
            return jsonify(
                {
                    "reader": {"connected": state.reader_connected, "error": state.reader_error},
                    "lock": {
                        "connected": state.lock_device_connected,
                        "error": state.lock_device_error,
                    },
                    "card_present": card_present,
                    "card": state.card if card_present else None,
                    "access": {
                        "assigned": assigned_uid is not None,
                        "assigned_uid": assigned_uid,
                        "checks_uid": access.checks_uid,
                        "last": state.last_access,
                    },
                    "last_open": {"ok": state.last_open_ok, "message": state.last_open_message},
                }
            )

    @app.route("/api/assign", methods=["POST"])
    def api_assign():
        if access.is_assigned:
            return jsonify({"ok": False, "message": "Ya hay una tarjeta asignada."}), 409
        with device_lock:
            identity = reader.poll()
            if identity is None:
                return jsonify({"ok": False, "message": "No hay ninguna tarjeta sobre el lector."}), 400
            reader.release_card()
            try:
                body = request.get_json(silent=True) or {}
                access.assign(reader, identity, check_uid=bool(body.get("check_uid", True)))
            except AlreadyAssignedError as exc:
                return jsonify({"ok": False, "message": str(exc)}), 409
            except AssignmentError as exc:
                return jsonify({"ok": False, "message": str(exc)}), 400
        with state.lock:
            state.last_access = None
        return jsonify({"ok": True, "message": f"Tarjeta {identity.uid} asignada."})

    @app.route("/api/unassign", methods=["POST"])
    def api_unassign():
        access.clear()
        with state.lock:
            state.last_access = None
        return jsonify({"ok": True, "message": "Asignación eliminada."})

    @app.route("/api/open", methods=["POST"])
    def api_open():
        """Apertura manual de prueba: NO comprueba ninguna tarjeta."""
        ok, message = pulse_lock()
        with state.lock:
            state.last_open_ok = ok
            state.last_open_message = message
        status = 200 if ok else (400 if lock_device is None else 500)
        return jsonify({"ok": ok, "message": message}), status

    return app
