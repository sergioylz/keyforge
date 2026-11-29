"""GUI web local de KeyForge: control de acceso de la demo.

Qué hace:
- Muestra en vivo la tarjeta presente en el lector (UID, tipo, ATR).
- Permite asignar UNA tarjeta a la cerradura (`keyforge.access`). Con una
  tarjeta asignada no se puede asignar otra hasta quitar la asignación.
- Clona una tarjeta en otra en dos pasos (leer origen, escribir destino).
- Cuando aparece una tarjeta y hay una asignada, verifica el UID y la
  autenticación del sector y abre la cerradura solo si pasa.

Arquitectura: Flask + polling de la página a /api/status cada segundo.
Un hilo en segundo plano hace polling del lector; todo acceso al lector
(polling, asignar, verificar) se serializa con `device_lock`, porque el
lector no admite operaciones concurrentes.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import os
import threading
import time
from dataclasses import dataclass, field

from flask import Flask, abort, jsonify, render_template, request, send_from_directory

from keyforge.core.models import CardType

from keyforge.access import (
    AccessController,
    AlreadyAssignedError,
    AssignmentError,
)
from keyforge.attacks.orchestrator import attack_card
from keyforge.clone import dump_card, randomize_card, save_dump, write_dump
from keyforge.core.models import CardDump
from keyforge.devices.acr122u import ACR122UDevice
from keyforge.devices.lock import PhysicalLock
from keyforge.fleet.audit import audit_fleet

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

    # Clonado en dos pasos: volcado del origen en memoria hasta escribir el destino
    clone_dump: CardDump | None = None
    clone_result: dict | None = None

    # Auditoría de flota: un volcado de claves por tarjeta auditada
    fleet_dumps: list[CardDump] = field(default_factory=list)
    fleet_active: bool = False
    fleet_busy: bool = False
    fleet_rearm: bool = False  # la tarjeta que ya está puesta debe contar al empezar
    fleet_last: dict | None = None  # {"ok", "message"} del último evento
    fleet_plan_md: str | None = None  # último plan generado (para el informe HTML)
    magic_by_uid: dict = field(default_factory=dict)  # resultado de la prueba de UID regrabable


def _ficha_dict(identity) -> dict:
    from dataclasses import asdict

    from keyforge.core.cardinfo import profile_for

    return asdict(profile_for(identity.card_type))


def _ai_enabled() -> bool:
    from keyforge.ai.report import llm_config

    return llm_config() is not None


FACTORY_KEY = b"\xff" * 6


def _fleet_dict(dumps: list[CardDump], active: bool = False, busy: bool = False, last: dict | None = None) -> dict:
    """Resumen de la flota para la GUI: tarjetas auditadas y claves repetidas."""
    from keyforge.core.analysis import analyze_card, fleet_score

    result = audit_fleet(list(dumps))
    analyses = [analyze_card(d) for d in dumps]
    score = fleet_score(analyses, len(result.reused_keys))
    from keyforge.core.analysis import level_for

    return {
        "score": score,
        "level": level_for(score),
        "active": active,
        "busy": busy,
        "last": last,
        "cards": [
            {
                "uid": d.identity.uid,
                "recovered": sum(1 for sk in d.sectors if sk.complete),
                "sectors": len(d.sectors),
                "score": an.score,
                "level": an.level,
            }
            for d, an in zip(dumps, analyses)
        ],
        "reused": [
            {"key": key.hex(), "factory": key == FACTORY_KEY, "uids": uids}
            for key, uids in result.reused_keys.items()
        ],
    }


class _Switch:
    """Delega en el objeto real o en el simulado según el modo demo. Así las
    rutas usan `reader` y `access` sin saber cuál está activo."""

    def __init__(self, real, sim, mode: dict):
        self.__dict__.update(real=real, sim=sim, mode=mode)

    @property
    def active(self):
        return self.sim if self.mode["demo"] else self.real

    def __getattr__(self, name):
        return getattr(self.active, name)


def create_app() -> Flask:
    app = Flask(__name__)
    state = AppState()
    access = AccessController()
    device_lock = threading.RLock()  # serializa todo acceso al lector
    lock_io = threading.Lock()  # serializa los comandos al Arduino

    # --- Lector: una única conexión durante toda la vida de la app ---
    from keyforge.devices.factory import device_name

    from keyforge.access import default_access_path
    from keyforge.devices.simulated import SimulatedDevice, SimulatedLock

    # Modo demo conmutable desde la GUI: lector, cerradura y empleados
    # simulados (los empleados de la demo van en un fichero aparte para no
    # mezclarse con los reales).
    mode = {"demo": device_name() == "sim"}
    if device_name() == "pm3":
        from keyforge.devices.proxmark3 import Proxmark3Device

        real_reader = Proxmark3Device()
    else:
        real_reader = ACR122UDevice()
    sim_reader = SimulatedDevice(initial=os.environ.get("KEYFORGE_SIM_CARD") or None)
    reader = _Switch(real_reader, sim_reader, mode)
    demo_path = default_access_path()
    access = _Switch(access, AccessController(demo_path.with_name(demo_path.stem + "-demo" + demo_path.suffix)), mode)
    app.config["KEYFORGE_READER"] = reader  # para los tests

    def poll_card():
        """reader.poll() + lo que ya se sabe de esa tarjeta: si se comprobó
        que es magic, lo anota para la ficha, el análisis y la flota."""
        identity = reader.poll()
        if identity is not None and identity.magic is None:
            identity.magic = state.magic_by_uid.get(identity.uid)
        return identity
    sim_reader.connect()
    real_status = {"ok": False, "error": None, "last_try": 0.0}

    def connect_real() -> None:
        """Intenta conectar el lector real (al arrancar, al salir del modo
        demo y cada pocos segundos mientras no esté conectado)."""
        real_status["last_try"] = time.monotonic()
        try:
            real_reader.connect()
            real_status.update(ok=True, error=None)
        except Exception as exc:  # noqa: BLE001
            real_status.update(ok=False, error=str(exc))

    connect_real()
    state.reader_connected = True if mode["demo"] else real_status["ok"]
    state.reader_error = None if mode["demo"] else real_status["error"]

    # --- Cerradura: opcional, solo si hay puerto configurado ---
    lock_port = os.environ.get("KEYFORGE_LOCK_PORT", "").strip()
    lock_device: PhysicalLock | None = None
    sim_lock = SimulatedLock()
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
        device = sim_lock if mode["demo"] else lock_device
        if device is None or not (mode["demo"] or state.lock_device_connected):
            return False, "La cerradura no está conectada."
        try:
            with lock_io:
                confirmed = device.open_lock()
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)
        return confirmed, (
            "Pulso enviado y confirmado por el Arduino."
            if confirmed
            else "Se envió el comando pero el Arduino no confirmó el pulso."
        )

    def audit_present_card(identity) -> None:
        """Modo auditoría de flota: audita cada tarjeta nueva que llega sin
        pedir nada al usuario. Se llama con `device_lock` ya tomado."""
        def note(ok: bool, message: str) -> None:
            with state.lock:
                state.fleet_last = {"ok": ok, "message": message}

        if not identity.card_type.is_mifare_classic_family:
            note(False, f"{identity.uid}: no es MIFARE Classic, se ignora.")
            return
        with state.lock:
            if any(d.identity.uid == identity.uid for d in state.fleet_dumps):
                state.fleet_last = {"ok": False, "message": f"{identity.uid} ya estaba en la flota."}
                return
            state.fleet_busy = True
        try:
            # dump_card también lee los bloques: el análisis de bits de
            # acceso y de contenido los necesita.
            dump = dump_card(reader, identity, total_sectors=16)
        except Exception as exc:  # noqa: BLE001
            with state.lock:
                state.fleet_busy = False
            note(False, f"Error auditando {identity.uid}: {exc}")
            return
        with state.lock:
            state.fleet_dumps.append(dump)
            state.fleet_busy = False
        recovered = sum(1 for sk in dump.sectors if sk.complete)
        note(True, f"{identity.uid} añadida ({recovered}/{len(dump.sectors)} sectores con clave). Retírala y acerca la siguiente.")

    def handle_new_card(identity) -> None:
        """Se ejecuta una vez cada vez que una tarjeta entra en el campo.

        Al terminar se cierra siempre la conexión persistente con la tarjeta:
        si se queda abierta (lo que pasaba tras un acceso concedido, que es el
        único caso que autentica), el ACR122U se queda enganchado a una
        tarjeta que ya no está y no detecta bien la siguiente."""
        reader.release_card()
        try:
            _handle_new_card(identity)
        finally:
            try:
                reader.release_card()
            except Exception:  # noqa: BLE001
                pass

    def _handle_new_card(identity) -> None:
        with state.lock:
            cloning = state.clone_dump is not None
        with state.lock:
            auditing = state.fleet_active
        if auditing:
            audit_present_card(identity)
            return
        if cloning or not access.is_assigned:
            return  # durante un clonado no se abre la cerradura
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
                "holder": decision.holder,
                "suspicious": decision.suspicious,
            }

    def poll_loop() -> None:
        armed = True
        absent = 0
        while True:
            with state.lock:
                if state.fleet_rearm:
                    armed = True
                    state.fleet_rearm = False
            try:
                with device_lock:
                    identity = poll_card()
                    if identity is not None and armed:
                        armed = False
                        handle_new_card(identity)
            except Exception as exc:  # noqa: BLE001 - un fallo de hardware no debe tumbar el hilo
                with state.lock:
                    state.reader_connected = False
                    state.reader_error = real_status["error"] or str(exc)
                if not mode["demo"] and time.monotonic() - real_status["last_try"] > 3:
                    with device_lock:
                        connect_real()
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
                        "card_type_label": identity.card_type.label,
                        "classic": identity.card_type.is_mifare_classic_family,
                        "ficha": _ficha_dict(identity),
                    }
                    state.card_last_seen = time.monotonic()

            if identity is None:
                absent += 1
                if absent >= ABSENT_POLLS_TO_REARM:
                    if not armed:
                        # La tarjeta se ha retirado: se descarta cualquier
                        # conexión que siga apuntando a ella.
                        with device_lock:
                            try:
                                reader.release_card()
                            except Exception:  # noqa: BLE001
                                pass
                    armed = True
            else:
                absent = 0
            time.sleep(POLL_INTERVAL_SECONDS)

    threading.Thread(target=poll_loop, daemon=True).start()

    # --- Rutas ---

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/magic", methods=["POST"])
    def api_magic():
        """¿UID regrabable? Reescribe el bloque 0 con sus mismos bytes."""
        from keyforge.core.magic import check_magic

        with device_lock:
            identity = poll_card()
            if identity is None:
                return jsonify({"ok": False, "message": "No hay ninguna tarjeta sobre el lector."}), 400
            reader.release_card()
            result = check_magic(reader, identity)
        if result.is_magic:
            state.magic_by_uid[identity.uid] = result.label
        elif result.status == "normal":
            state.magic_by_uid.pop(identity.uid, None)
        return jsonify({"ok": True, "status": result.status, "magic": result.label,
                        "message": result.summary(), "detail": result.detail})

    @app.route("/api/harden/available")
    def api_harden_available():
        from keyforge.harden import master_key_configured

        return jsonify({"available": master_key_configured()})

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
                        "connected": True if mode["demo"] else state.lock_device_connected,
                        "error": None if mode["demo"] else state.lock_device_error,
                    },
                    "ai_enabled": _ai_enabled(),
                    "demo": mode["demo"],
                    "sim": (
                        {"cards": sim_reader.cards(), "current": sim_reader.current}
                        if mode["demo"] else None
                    ),
                    "card_present": card_present,
                    "card": state.card if card_present else None,
                    "access": {
                        "assigned": assigned_uid is not None,
                        "cards": access.cards(),
                        "log": access.log(12),
                        "last": state.last_access,
                    },
                    "clone": {
                        "stage": "source_ready" if state.clone_dump else "idle",
                        "source_uid": state.clone_dump.identity.uid if state.clone_dump else None,
                        "blocks": len(state.clone_dump.raw_blocks) if state.clone_dump else 0,
                        "result": state.clone_result,
                    },
                    "fleet": _fleet_dict(state.fleet_dumps, state.fleet_active, state.fleet_busy, state.fleet_last),
                    "last_open": {"ok": state.last_open_ok, "message": state.last_open_message},
                }
            )

    @app.route("/api/assign", methods=["POST"])
    def api_assign():
        body = request.get_json(silent=True) or {}
        holder = str(body.get("holder", "")).strip()
        if not holder:
            return jsonify({"ok": False, "message": "Escribe el nombre del titular."}), 400
        with device_lock:
            identity = poll_card()
            if identity is None:
                return jsonify({"ok": False, "message": "No hay ninguna tarjeta sobre el lector."}), 400
            reader.release_card()
            try:
                access.assign(
                    reader, identity, check_uid=bool(body.get("check_uid", True)),
                    holder=holder, allowed=bool(body.get("allowed", True)),
                    rolling=bool(body.get("rolling", False)),
                )
            except AlreadyAssignedError as exc:
                return jsonify({"ok": False, "message": str(exc)}), 409
            except AssignmentError as exc:
                return jsonify({"ok": False, "message": str(exc)}), 400
        with state.lock:
            state.last_access = None
        return jsonify({"ok": True, "message": f"Tarjeta {identity.uid} registrada a nombre de {holder}."})

    @app.route("/api/cards/<uid>/allowed", methods=["POST"])
    def api_card_allowed(uid):
        allowed = bool((request.get_json(silent=True) or {}).get("allowed"))
        try:
            access.set_allowed(uid, allowed)
        except AssignmentError as exc:
            return jsonify({"ok": False, "message": str(exc)}), 404
        return jsonify({"ok": True, "message": "Permiso actualizado."})

    @app.route("/api/cards/<uid>", methods=["DELETE"])
    def api_card_delete(uid):
        try:
            access.remove(uid)
        except AssignmentError as exc:
            return jsonify({"ok": False, "message": str(exc)}), 404
        return jsonify({"ok": True, "message": f"Tarjeta {uid} eliminada."})

    @app.route("/api/report", methods=["POST"])
    def api_report():
        """Equivalente a `read --report` de la CLI: identifica la tarjeta que
        hay sobre el lector, genera su informe y lo guarda en reports/."""
        from pathlib import Path

        from keyforge.core.cardinfo import render_markdown

        with device_lock:
            identity = poll_card()
            if identity is None:
                return jsonify({"ok": False, "message": "No hay ninguna tarjeta sobre el lector."}), 400
            reader.release_card()

        notes = []
        holder = access.holder_of(identity.uid)
        if holder is not None:
            notes.append(f"Esta tarjeta está registrada en la cerradura de la demo a nombre de {holder}.")
        ai_summary = None
        if (request.get_json(silent=True) or {}).get("ai"):
            from keyforge.ai.report import LLMError, summarize
            from keyforge.core.cardinfo import profile_for

            try:
                ai_summary = summarize(profile_for(identity.card_type))
            except LLMError as exc:
                notes.append(f"Resumen con IA no disponible: {exc}")
        markdown = render_markdown(identity, extra_notes=notes, ai_summary=ai_summary)

        out_dir = Path(os.environ.get("KEYFORGE_REPORTS_DIR", "reports"))
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / f"{identity.uid}.md"
        out.write_text(markdown, encoding="utf-8")
        return jsonify({"ok": True, "message": f"Informe guardado en {out}", "path": str(out), "markdown": markdown})

    def _analyze_desfire(identity, check_key: bool = False):
        """Inventario DESFire sin claves (se llama con device_lock tomado)."""
        from keyforge.core.analysis import level_for
        from keyforge.core.desfire import NOT_DESFIRE_MESSAGE, DesfireError, default_key_short, inventory, render_markdown as desfire_md

        transceive = getattr(reader, "transceive", None)
        if transceive is None:
            return jsonify({"ok": False, "message": "Este lector no puede enviar comandos DESFire."}), 400
        reader.release_card()
        try:
            info = inventory(transceive, identity.uid, check_default_key=check_key)
        except DesfireError:
            return jsonify({"ok": False, "message": NOT_DESFIRE_MESSAGE}), 400
        except RuntimeError as exc:
            return jsonify({"ok": False, "message": f"Error hablando con la tarjeta: {exc}"}), 400
        markdown = desfire_md(info, identity.uid)
        out_dir = Path(os.environ.get("KEYFORGE_REPORTS_DIR", "reports"))
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / f"analisis-{identity.uid}.md"
        out.write_text(markdown, encoding="utf-8")
        return jsonify({
            "ok": True, "score": info.score, "level": level_for(info.score), "markdown": markdown,
            "message": " ".join(filter(None, [
                f"{info.generation}: riesgo {info.score}/100 ({level_for(info.score)}).",
                default_key_short(info), f"Guardado en {out}",
            ])),
        })

    @app.route("/api/analyze", methods=["POST"])
    def api_analyze():
        """Vuelca la tarjeta presente y analiza su configuración y contenido."""
        from keyforge.core.analysis import analyze_card, render_markdown as analysis_md

        with device_lock:
            identity = poll_card()
            if identity is None:
                return jsonify({"ok": False, "message": "No hay ninguna tarjeta sobre el lector."}), 400
            if identity.card_type is CardType.ISO14443_4:
                body = request.get_json(silent=True) or {}
                return _analyze_desfire(identity, bool(body.get("check_key")))
            if not identity.card_type.is_mifare_classic_family:
                return jsonify({"ok": False, "message": f"{identity.card_type.label}: este análisis cubre MIFARE Classic y DESFire."}), 400
            reader.release_card()
            try:
                dump = dump_card(reader, identity, total_sectors=16)
            except Exception as exc:  # noqa: BLE001
                return jsonify({"ok": False, "message": f"Error leyendo la tarjeta: {exc}"}), 500
        analysis = analyze_card(dump)
        markdown = analysis_md(analysis)
        out_dir = Path(os.environ.get("KEYFORGE_REPORTS_DIR", "reports"))
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / f"analisis-{identity.uid}.md"
        out.write_text(markdown, encoding="utf-8")
        return jsonify({
            "ok": True, "score": analysis.score, "level": analysis.level,
            "markdown": markdown, "message": f"Riesgo {analysis.score}/100 ({analysis.level}). Guardado en {out}",
        })

    @app.route("/api/randomize", methods=["POST"])
    def api_randomize():
        """Reinicia la tarjeta presente con datos aleatorios (borra su contenido).
        Con new_uid también cambia el UID (solo magic)."""
        body = request.get_json(silent=True) or {}
        with device_lock:
            identity = poll_card()
            if identity is None:
                return jsonify({"ok": False, "message": "No hay ninguna tarjeta sobre el lector."}), 400
            if not identity.card_type.is_mifare_classic_family:
                return jsonify({"ok": False, "message": "Solo se admiten tarjetas MIFARE Classic."}), 400
            reader.release_card()
            report = randomize_card(reader, new_uid=bool(body.get("new_uid")))
        with state.lock:
            state.last_access = None
        if report.ok:
            return jsonify({"ok": True, "message": f"Tarjeta reiniciada ({len(report.written)} bloques reescritos)."})
        detail = "; ".join(f"bloque {b}: {r}" for b, r in report.failed[:3])
        return jsonify({"ok": False, "message": f"Reinicio con errores. {detail}"}), 500

    @app.route("/api/harden", methods=["POST"])
    def api_harden():
        """Securiza la tarjeta presente (o la restaura con restore=true)."""
        from keyforge.harden import HardenError, harden_card, master_key_from_env, restore_card, sync_access

        body = request.get_json(silent=True) or {}
        restore = bool(body.get("restore"))
        try:
            master = master_key_from_env()
        except HardenError as exc:
            return jsonify({"ok": False, "message": str(exc)}), 400
        with device_lock:
            identity = poll_card()
            if identity is None:
                return jsonify({"ok": False, "message": "No hay ninguna tarjeta sobre el lector."}), 400
            if not identity.card_type.is_mifare_classic_family:
                return jsonify({"ok": False, "message": "Solo se pueden securizar tarjetas MIFARE Classic."}), 400
            reader.release_card()
            fn = restore_card if restore else harden_card
            report = fn(reader, identity, master)
        synced = sync_access(access, report, master, restored=restore)
        with state.lock:
            state.last_access = None
        markdown = report.render_markdown()
        if identity.magic:
            markdown += (f"\n\n_Aviso: tarjeta magic ({identity.magic}). Su UID se puede regrabar y algunas "
                         "(Gen 1a) tienen una puerta trasera que ignora las claves._")
        if synced:
            markdown += "\n\n_Tarjeta registrada en el control de acceso: clave actualizada._"
        return jsonify({"ok": report.ok, "message": report.summary(), "markdown": markdown}), (200 if report.ok else 500)

    @app.route("/api/revoke", methods=["POST"])
    def api_revoke():
        """Renueva el secreto de la tarjeta presente: las copias anteriores
        dejan de abrir la cerradura."""
        with device_lock:
            identity = poll_card()
            if identity is None:
                return jsonify({"ok": False, "message": "No hay ninguna tarjeta sobre el lector."}), 400
            reader.release_card()
            try:
                access.rotate(reader, identity)
            except AssignmentError as exc:
                return jsonify({"ok": False, "message": str(exc)}), 400
        with state.lock:
            state.last_access = None
        return jsonify(
            {
                "ok": True,
                "message": "Secreto renovado: las copias anteriores de esta tarjeta ya no abren la cerradura.",
            }
        )

    @app.route("/api/unassign", methods=["POST"])
    def api_unassign():
        access.clear()
        with state.lock:
            state.last_access = None
        return jsonify({"ok": True, "message": "Todas las tarjetas registradas se han eliminado."})

    @app.route("/api/clone/read", methods=["POST"])
    def api_clone_read():
        """Paso 1: vuelca la tarjeta que hay sobre el lector (origen)."""
        with device_lock:
            identity = poll_card()
            if identity is None:
                return jsonify({"ok": False, "message": "No hay ninguna tarjeta sobre el lector."}), 400
            reader.release_card()
            try:
                dump = dump_card(reader, identity)
            except Exception as exc:  # noqa: BLE001
                return jsonify({"ok": False, "message": f"Error leyendo la tarjeta: {exc}"}), 500
        if not dump.raw_blocks:
            return jsonify({"ok": False, "message": "No se pudo abrir ningún sector con las claves conocidas."}), 400
        save_dump(dump, os.environ.get("KEYFORGE_DUMPS_DIR", "dumps"))
        with state.lock:
            state.clone_dump = dump
            state.clone_result = None
        return jsonify({"ok": True, "message": f"Origen {identity.uid} leído ({len(dump.raw_blocks)} bloques)."})

    @app.route("/api/clone/write", methods=["POST"])
    def api_clone_write():
        """Paso 2: escribe el volcado en la tarjeta que haya ahora (destino)."""
        body = request.get_json(silent=True) or {}
        with state.lock:
            dump = state.clone_dump
        if dump is None:
            return jsonify({"ok": False, "message": "Primero hay que leer la tarjeta origen."}), 400
        with device_lock:
            identity = poll_card()
            if identity is None:
                return jsonify({"ok": False, "message": "No hay ninguna tarjeta sobre el lector."}), 400
            if identity.uid == dump.identity.uid:
                return jsonify({"ok": False, "message": "Esa es la tarjeta origen; acerca la de destino."}), 400
            reader.release_card()
            # Por defecto se intenta copiar también el UID: es lo que hace que
            # la copia sea idéntica. Si el destino no es magic, solo falla eso.
            want_uid = bool(body.get("include_block0", True))
            try:
                report = write_dump(reader, dump, include_block0=want_uid)
            except Exception as exc:  # noqa: BLE001
                return jsonify({"ok": False, "message": f"Error escribiendo: {exc}"}), 500
            # Se vuelve a leer la tarjeta para mostrar el UID con el que ha quedado.
            reader.release_card()
            try:
                after = reader.poll()
            except Exception:  # noqa: BLE001
                after = None
        final_uid = after.uid if after is not None else None
        uid_copied = final_uid == dump.identity.uid
        failed = [(b, r) for b, r in report.failed if b != 0]
        if want_uid and not uid_copied:
            uid_note = "La tarjeta destino no deja escribir el bloque 0 (no es magic): se han copiado los datos, pero no el UID."
        elif not want_uid:
            uid_note = "No se ha copiado el UID: la copia tiene un UID distinto del de la original."
        else:
            uid_note = ""
        if uid_copied:
            state.magic_by_uid.pop(identity.uid, None)
        result = {
            "ok": not failed,
            "source_uid": dump.identity.uid,
            "target_uid": identity.uid,
            "final_uid": final_uid,
            "uid_copied": uid_copied,
            "uid_note": uid_note,
            "written": len([b for b in report.written if b != 0]),
            "failed": [{"block": b, "reason": r} for b, r in failed],
        }
        with state.lock:
            state.clone_result = result
            state.clone_dump = None
        return jsonify({"ok": result["ok"], **result})

    @app.route("/api/clone/cancel", methods=["POST"])
    def api_clone_cancel():
        with state.lock:
            state.clone_dump = None
        return jsonify({"ok": True})

    @app.route("/api/fleet/start", methods=["POST"])
    def api_fleet_start():
        """Empieza una auditoría: cada tarjeta nueva que se acerque se audita sola."""
        with state.lock:
            state.fleet_dumps = []
            state.fleet_plan_md = None
            state.fleet_active = True
            state.fleet_rearm = True
            state.fleet_last = {"ok": True, "message": "Auditoría en marcha: ve acercando las tarjetas."}
        return jsonify({"ok": True, "message": "Auditoría de flota iniciada."})

    @app.route("/api/fleet/stop", methods=["POST"])
    def api_fleet_stop():
        # Se espera a que termine la tarjeta en curso (el lock del lector).
        with device_lock:
            with state.lock:
                state.fleet_active = False
                state.fleet_last = None
                total = len(state.fleet_dumps)
        return jsonify({"ok": True, "message": f"Auditoría detenida con {total} tarjetas."})

    @app.route("/api/fleet/plan", methods=["POST"])
    def api_fleet_plan():
        """Plan de remediación de la flota auditada (reglas + IA opcional)."""
        from keyforge.ai.strategy import plan as make_plan, render_markdown as plan_md

        with state.lock:
            dumps = list(state.fleet_dumps)
            active = state.fleet_active
        if active:
            return jsonify({"ok": False, "message": "Detén la auditoría antes de pedir el plan."}), 409
        if not dumps:
            return jsonify({"ok": False, "message": "No hay tarjetas auditadas en la flota."}), 400
        body = request.get_json(silent=True) or {}
        result = make_plan(dumps, use_ai=bool(body.get("ai")))
        markdown = plan_md(result)
        out_dir = Path(os.environ.get("KEYFORGE_REPORTS_DIR", "reports"))
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = out_dir / f"plan-flota-{stamp}.md"
        path.write_text(markdown, encoding="utf-8")
        with state.lock:
            state.fleet_plan_md = markdown
        return jsonify({"ok": True, "markdown": markdown, "path": str(path), "ai_error": result.ai_error})

    @app.route("/api/fleet/report", methods=["POST"])
    def api_fleet_report():
        """Informe de auditoría en un único HTML: plan de la flota (el último
        generado, o uno sin IA si no se pidió), empleados y registro de accesos."""
        from keyforge.ai.strategy import plan as make_plan, render_markdown as plan_md
        from keyforge.report_html import build_report

        with state.lock:
            dumps = list(state.fleet_dumps)
            active = state.fleet_active
            markdown = state.fleet_plan_md
        if active:
            return jsonify({"ok": False, "message": "Detén la auditoría antes de generar el informe."}), 409
        if not dumps:
            return jsonify({"ok": False, "message": "No hay tarjetas auditadas en la flota."}), 400
        if not markdown:
            markdown = plan_md(make_plan(dumps, use_ai=False))
        html_doc = build_report(
            f"Auditoría de {len(dumps)} tarjetas",
            markdown,
            device=device_name(),
            cards=access.cards(),
            log=access.log(50),
        )
        out_dir = Path(os.environ.get("KEYFORGE_REPORTS_DIR", "reports"))
        out_dir.mkdir(parents=True, exist_ok=True)
        name = f"informe-{datetime.now().strftime('%Y%m%d-%H%M%S')}.html"
        (out_dir / name).write_text(html_doc, encoding="utf-8")
        return jsonify({"ok": True, "path": str(out_dir / name), "url": f"/reports/{name}"})

    @app.route("/reports/<name>")
    def serve_report(name: str):
        # Solo los informes HTML generados aquí; nada más de la carpeta.
        import re as _re

        if not _re.fullmatch(r"informe-\d{8}-\d{6}\.html", name):
            abort(404)
        out_dir = Path(os.environ.get("KEYFORGE_REPORTS_DIR", "reports")).resolve()
        return send_from_directory(out_dir, name)

    @app.route("/api/fleet/reset", methods=["POST"])
    def api_fleet_reset():
        with state.lock:
            state.fleet_dumps = []
            state.fleet_last = None
            state.fleet_plan_md = None
        return jsonify({"ok": True, "message": "Flota vaciada."})

    @app.route("/api/demo", methods=["POST"])
    def api_demo():
        """Activa o desactiva el modo demo sin reiniciar la GUI."""
        on = bool((request.get_json(silent=True) or {}).get("on"))
        with device_lock:
            try:
                reader.release_card()
            except Exception:  # noqa: BLE001
                pass
            mode["demo"] = on
            if not on and not real_status["ok"]:
                connect_real()
            with state.lock:
                state.card = None
                state.last_access = None
                state.clone_dump = None
                state.clone_result = None
                state.fleet_active = False
                state.fleet_dumps = []
                state.fleet_last = None
                state.fleet_plan_md = None
                state.magic_by_uid.clear()
                state.reader_connected = True if on else real_status["ok"]
                state.reader_error = None if on else real_status["error"]
        if on:
            return jsonify({"ok": True, "demo": True, "message": "Modo demo: lector, cerradura y empleados simulados."})
        msg = "Lector real." if real_status["ok"] else f"Lector real no disponible: {real_status['error']}"
        return jsonify({"ok": True, "demo": False, "message": msg})

    @app.route("/api/sim/place", methods=["POST"])
    def api_sim_place():
        """Modo demo: pone o quita una tarjeta de la mesa de pruebas."""
        if not mode["demo"]:
            return jsonify({"ok": False, "message": "Solo en modo demo."}), 400
        name = (request.get_json(silent=True) or {}).get("name")
        with device_lock:
            if not name:
                reader.remove()
                return jsonify({"ok": True, "message": "Tarjeta retirada."})
            try:
                reader.place(name)
            except KeyError:
                return jsonify({"ok": False, "message": "Tarjeta desconocida."}), 404
        return jsonify({"ok": True, "message": f"Tarjeta «{name}» sobre el lector."})

    @app.route("/api/open", methods=["POST"])
    def api_open():
        """Apertura manual de prueba: NO comprueba ninguna tarjeta."""
        ok, message = pulse_lock()
        with state.lock:
            state.last_open_ok = ok
            state.last_open_message = message
        status = 200 if ok else (400 if (lock_device is None and not mode["demo"]) else 500)
        return jsonify({"ok": ok, "message": message}), status

    return app
