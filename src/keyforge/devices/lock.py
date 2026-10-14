"""Control del circuito de validación física: relé 5V + cerradura
eléctrica de gancho 12V (tipo armario/taquilla).

El pin IN del módulo de relé lo controla un Arduino (conectado por USB
al ordenador donde corre KeyForge), no un GPIO directo del ordenador:
el Arduino solo actúa de "interruptor remoto" — recibe por serie la
orden de abrir y pone su pin digital en HIGH/LOW, nada de lógica de
NFC ni de ataque corre en él. Si el relé recibe HIGH en IN, cierra el
contacto COM↔NO y pasa corriente a la bobina de la cerradura, que
libera el gancho.

A diferencia de una cerradura solenoide de puerta (que se mantiene
energizada mientras se quiere la puerta abierta), esta es de tipo
"pulso": el electroimán solo debe energizarse brevemente (el
fabricante especifica un máximo de 0.2s; energizarla más tiempo puede
dañar la bobina). El gancho, una vez liberado, se mantiene abierto por
el propio mecanismo de muelle hasta que la puerta se vuelve a cerrar
manualmente — no hace falta sostener la señal.

La cerradura trae además un segundo par de cables (contacto NO/C) de
feedback de estado de puerta, no usado todavía; queda como ampliación
posible para que KeyForge confirme por hardware que la puerta se abrió
de verdad, no solo que se envió el pulso.

Recomendado: diodo de protección (flyback, p.ej. 1N4007) en paralelo
con la bobina de la cerradura, para proteger el relé de los picos de
tensión típicos de cualquier carga inductiva al cortar la corriente.

La llamada a open_lock() solo debe hacerse después de una autenticación
completa por sectores (no solo lectura de UID) — es la pieza que
convierte la demo física en una prueba real del ataque, no un atajo.
"""

from __future__ import annotations

import time

# Límite duro de fábrica para esta cerradura: no energizar más de 0.2s.
# Se deja con margen (0.15s) y se recorta cualquier valor mayor para
# que un error de configuración no pueda dañar el electroimán.
MAX_PULSE_SECONDS = 0.2


class PhysicalLock:
    def __init__(self, relay_pin: int, hold_seconds: float = 0.15):
        if hold_seconds > MAX_PULSE_SECONDS:
            raise ValueError(
                f"hold_seconds={hold_seconds} supera el máximo seguro de "
                f"{MAX_PULSE_SECONDS}s para esta cerradura (riesgo de dañar "
                "el electroimán)."
            )
        self.relay_pin = relay_pin
        self.hold_seconds = hold_seconds
        self._gpio = None

    def setup(self) -> None:
        # TODO: inicializar GPIO real (RPi.GPIO o gpiozero), modo OUT en
        # self.relay_pin, estado inicial LOW (relé desactivado / cerrado)
        raise NotImplementedError

    def open_lock(self) -> None:
        """Activa el relé durante hold_seconds (pulso breve) y lo
        desactiva. Llamar SOLO tras una autenticación por sectores
        exitosa."""
        # TODO: GPIO.output(self.relay_pin, GPIO.HIGH)
        # time.sleep(self.hold_seconds)
        # GPIO.output(self.relay_pin, GPIO.LOW)
        raise NotImplementedError

    def cleanup(self) -> None:
        # TODO: GPIO.cleanup()
        raise NotImplementedError
