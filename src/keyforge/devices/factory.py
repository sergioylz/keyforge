"""Elige el lector según la configuración: ACR122U (por defecto) o Proxmark3.

Se elige con la opción `--device` de la CLI o con KEYFORGE_DEVICE en el
.env (`acr122u` o `pm3`)."""

from __future__ import annotations

import os

from keyforge.devices.base import NFCDevice

DEVICES = ("acr122u", "pm3", "sim")


def device_name() -> str:
    name = os.environ.get("KEYFORGE_DEVICE", "acr122u").strip().lower() or "acr122u"
    if name not in DEVICES:
        raise RuntimeError(f"KEYFORGE_DEVICE={name!r} no es válido: usa {' o '.join(DEVICES)}.")
    return name


def open_device(name: str | None = None) -> NFCDevice:
    name = (name or device_name()).lower()
    if name == "sim":
        from keyforge.devices.simulated import from_env

        return from_env()
    if name == "pm3":
        from keyforge.devices.proxmark3 import Proxmark3Device

        return Proxmark3Device()
    from keyforge.devices.acr122u import ACR122UDevice

    return ACR122UDevice()
