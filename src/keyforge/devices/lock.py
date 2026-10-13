"""Control del circuito de validación física: relé 5V + cerradura
solenoide 12V.

Pensado para ejecutarse en una Raspberry Pi (GPIO) controlando el pin
IN del módulo de relé. Si el relé recibe HIGH, se cierra el contacto y
pasa corriente a la cerradura, que se abre.

La llamada a open_lock() solo debe hacerse después de una autenticación
completa por sectores (no solo lectura de UID) — es la pieza que
convierte la demo física en una prueba real del ataque, no un atajo.
"""

from __future__ import annotations

import time


class PhysicalLock:
    def __init__(self, relay_pin: int, hold_seconds: float = 2.0):
        self.relay_pin = relay_pin
        self.hold_seconds = hold_seconds
        self._gpio = None

    def setup(self) -> None:
        # TODO: inicializar GPIO real (RPi.GPIO o gpiozero), modo OUT en
        # self.relay_pin, estado inicial LOW (relé desactivado / cerrado)
        raise NotImplementedError

    def open_lock(self) -> None:
        """Activa el relé durante hold_seconds y luego lo desactiva.
        Llamar SOLO tras una autenticación por sectores exitosa."""
        # TODO: GPIO.output(self.relay_pin, GPIO.HIGH)
        # time.sleep(self.hold_seconds)
        # GPIO.output(self.relay_pin, GPIO.LOW)
        raise NotImplementedError

    def cleanup(self) -> None:
        # TODO: GPIO.cleanup()
        raise NotImplementedError
