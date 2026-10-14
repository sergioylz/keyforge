"""Control del circuito de validación física: relé 5V + cerradura
eléctrica de gancho 12V (tipo armario/taquilla), a través de un Arduino
conectado por USB.

El Arduino (sketch en `hardware/arduino/relay_control/relay_control.ino`)
actúa de "interruptor remoto": recibe un byte por el puerto serie
virtual y pone su pin digital (D7) en HIGH/LOW. Nada de lógica de NFC
ni de ataque corre en el Arduino — toda la decisión ("¿se autenticó
correctamente esta tarjeta?") se toma en Python, y `PhysicalLock` solo
traduce esa decisión en un comando serie.

Si el relé recibe HIGH en IN, cierra el contacto COM↔NO y pasa corriente
a la bobina de la cerradura, que libera el gancho.

A diferencia de una cerradura solenoide de puerta (que se mantiene
energizada mientras se quiere la puerta abierta), esta es de tipo
"pulso": el electroimán solo debe energizarse brevemente (el
fabricante especifica un máximo de 0.2s; energizarla más tiempo puede
dañar la bobina). El gancho, una vez liberado, se mantiene abierto por
el propio mecanismo de muelle hasta que la puerta se vuelve a cerrar
manualmente — no hace falta sostener la señal. El propio sketch de
Arduino aplica el pulso y lo corta él mismo (no depende de que Python
mande un segundo comando a tiempo).

La cerradura trae además un segundo par de cables (contacto NO/C) de
feedback de estado de puerta, no usado todavía; queda como ampliación
posible para que KeyForge confirme por hardware que la puerta se abrió
de verdad, no solo que se envió el pulso.

Protección recomendada y montada: diodo 1N4007 (flyback) en paralelo
con la bobina de la cerradura — ver `hardware/README.md`.

La llamada a open_lock() solo debe hacerse después de una autenticación
completa por sectores (no solo lectura de UID) — es la pieza que
convierte la demo física en una prueba real del ataque, no un atajo.
"""

from __future__ import annotations

import time

import serial

# Límite duro de fábrica para esta cerradura: no energizar más de 0.2s.
# El propio Arduino aplica un pulso de 0.15s (ver relay_control.ino);
# este valor se usa aquí solo para validar hold_seconds si algún día se
# pasa a un control que no sea de pulso fijo, y como documentación del
# límite real.
MAX_PULSE_SECONDS = 0.2

# Tiempo que tarda un Arduino en re-arrancar tras abrirse el puerto
# serie (el bootloader se reinicia al conectar). Si no se espera, el
# primer comando enviado se pierde.
_ARDUINO_BOOT_DELAY_SECONDS = 2.0

# Cuánto esperar una respuesta ("OK"/"PONG") antes de considerar que
# algo ha ido mal (cable desconectado, sketch no cargado, puerto
# equivocado, etc.)
_SERIAL_READ_TIMEOUT_SECONDS = 2.0


class PhysicalLock:
    """Abre la cerradura física a través de un Arduino conectado por USB.

    Parameters
    ----------
    port:
        Puerto serie del Arduino (p.ej. "/dev/ttyUSB0" en Linux,
        "/dev/cu.usbserial-XXXX" en macOS, "COM3" en Windows).
    baudrate:
        Debe coincidir con el `Serial.begin(...)` del sketch (9600).
    hold_seconds:
        Documental únicamente: el pulso real lo decide el Arduino
        (PULSE_MS en el sketch). Se valida contra MAX_PULSE_SECONDS
        para detectar configuraciones inconsistentes.
    """

    def __init__(
        self,
        port: str,
        baudrate: int = 9600,
        hold_seconds: float = 0.15,
    ):
        if hold_seconds > MAX_PULSE_SECONDS:
            raise ValueError(
                f"hold_seconds={hold_seconds} supera el máximo seguro de "
                f"{MAX_PULSE_SECONDS}s para esta cerradura (riesgo de dañar "
                "el electroimán)."
            )
        self.port = port
        self.baudrate = baudrate
        self.hold_seconds = hold_seconds
        self._serial: serial.Serial | None = None

    def setup(self) -> None:
        """Abre el puerto serie y espera a que el Arduino arranque."""
        self._serial = serial.Serial(
            self.port, self.baudrate, timeout=_SERIAL_READ_TIMEOUT_SECONDS
        )
        time.sleep(_ARDUINO_BOOT_DELAY_SECONDS)

    def ping(self) -> bool:
        """Comprueba que el Arduino responde, sin mover el relé.

        Útil para una prueba de conectividad rápida antes de la demo
        real (ver scripts/test_lock_manual.py).
        """
        self._ensure_open()
        self._serial.reset_input_buffer()
        self._serial.write(b"p")
        response = self._serial.readline().decode(errors="replace").strip()
        return response == "PONG"

    def open_lock(self) -> bool:
        """Envía el pulso de apertura. Llamar SOLO tras una
        autenticación por sectores exitosa.

        Devuelve True si el Arduino confirmó el pulso ("OK"), False si
        no hubo respuesta a tiempo (posible problema de cableado o de
        puerto).
        """
        self._ensure_open()
        self._serial.reset_input_buffer()
        self._serial.write(b"o")
        response = self._serial.readline().decode(errors="replace").strip()
        return response == "OK"

    def cleanup(self) -> None:
        if self._serial is not None and self._serial.is_open:
            self._serial.close()
        self._serial = None

    def _ensure_open(self) -> None:
        if self._serial is None or not self._serial.is_open:
            raise RuntimeError(
                "PhysicalLock.setup() debe llamarse antes de usar el relé."
            )

    def __enter__(self) -> "PhysicalLock":
        self.setup()
        return self

    def __exit__(self, *exc_info) -> None:
        self.cleanup()
