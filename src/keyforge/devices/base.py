"""Interfaz común de dispositivo lector/escritor NFC.

Esta es la pieza central de la arquitectura: attacks/ y fleet/ trabajan
contra esta interfaz, nunca contra un lector concreto. Ahora mismo solo
existe la implementación ACR122UDevice (ver devices/acr122u.py), pero
cualquier otro transceptor (incluido un futuro Proxmark3 en modo raw)
puede añadirse implementando esta misma interfaz, sin tocar la lógica
de ataque.
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from keyforge.core.models import CardIdentity


class NFCDevice(ABC):
    """Contrato mínimo que cualquier lector debe cumplir."""

    @abstractmethod
    def connect(self) -> None:
        """Abre la conexión con el hardware (puerto serie/USB)."""

    @abstractmethod
    def disconnect(self) -> None:
        """Cierra la conexión de forma segura."""

    @abstractmethod
    def poll(self) -> CardIdentity | None:
        """Busca una tarjeta en el campo del lector. Devuelve su
        identidad (UID, ATQA, SAK) o None si no hay ninguna presente."""

    @abstractmethod
    def authenticate(self, sector: int, key: bytes, key_type: str = "A") -> bool:
        """Intenta autenticar contra un sector con una clave dada.
        key_type es 'A' o 'B'. Devuelve True si la autenticación tuvo éxito."""

    @abstractmethod
    def read_block(self, block: int) -> bytes:
        """Lee un bloque de 16 bytes. Requiere autenticación previa del
        sector al que pertenece ese bloque."""

    @abstractmethod
    def write_block(self, block: int, data: bytes) -> None:
        """Escribe un bloque de 16 bytes. Usado en el clonado hacia
        una magic card. Requiere autenticación previa."""

    def __enter__(self) -> "NFCDevice":
        self.connect()
        return self

    def __exit__(self, *exc) -> None:
        self.disconnect()
