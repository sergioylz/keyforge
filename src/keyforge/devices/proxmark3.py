"""Implementación de NFCDevice sobre una Proxmark3 con el cliente Iceman.

KeyForge NO incluye el código de Iceman: lo ejecuta como un programa
externo (`proxmark3 <puerto> -c "<comando>"`), lee su salida de texto y la
interpreta aquí. Así:
- la radio y la autenticación las hace software existente y mantenido
  (en la memoria: funcionalidad "cubierta mediante software existente");
- KeyForge no queda ligado a la licencia GPL-3.0 del cliente, que se
  instala aparte;
- el resto de KeyForge (ficha, informe, flota, GUI, IA) no cambia: solo ve
  la interfaz `NFCDevice`.

Configuración (en el .env):
  KEYFORGE_PM3_PATH  ruta al ejecutable del cliente (proxmark3 / proxmark3.exe)
  KEYFORGE_PM3_PORT  puerto de la Proxmark3 (p. ej. COM5 en Windows)

La salida del cliente cambia entre versiones: el parser es tolerante y
los tests usan salidas grabadas (tests/fixtures/pm3/). Si se actualiza el
cliente, se regraban las salidas y se repasan los tests.
"""

from __future__ import annotations

import os
import re
import subprocess
from typing import Callable

from keyforge.core.models import CardIdentity, CardType
from keyforge.devices.acr122u import detect_card_type
from keyforge.devices.base import NFCDevice

# Un comando del cliente arranca, conecta con la Proxmark3 y termina: unos
# segundos. Las búsquedas de baja frecuencia son las más lentas.
_COMMAND_TIMEOUT_SECONDS = 30.0

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_HEX_BYTE = r"[0-9A-Fa-f]{2}"
_UID_RE = re.compile(rf"UID\s*[:.]+\s*((?:{_HEX_BYTE}\s?){{4,10}})")
_ATQA_RE = re.compile(rf"ATQA\s*[:.]+\s*({_HEX_BYTE})\s?({_HEX_BYTE})")
_SAK_RE = re.compile(rf"SAK\s*[:.]+\s*({_HEX_BYTE})")
_MAGIC_RE = re.compile(r"Magic capabilities\s*[:.]+\s*(.+)", re.IGNORECASE)
_BLOCK_RE = re.compile(rf"^(?:\[.\])?\s*\d+\s*\|\s*((?:{_HEX_BYTE}\s){{15}}{_HEX_BYTE})", re.MULTILINE)

Runner = Callable[[str], str]


def strip_ansi(text: str) -> str:
    return _ANSI.sub("", text)


def make_subprocess_runner(path: str, port: str, timeout: float = _COMMAND_TIMEOUT_SECONDS) -> Runner:
    """Runner real: ejecuta un comando del cliente Iceman y devuelve su salida."""

    def run(command: str) -> str:
        try:
            result = subprocess.run(
                [path, port, "-c", command],
                capture_output=True,
                text=True,
                timeout=timeout,
                encoding="utf-8",
                errors="replace",
            )
        except FileNotFoundError as exc:
            raise RuntimeError(
                f"No se encuentra el cliente de la Proxmark3 en {path!r} (revisa KEYFORGE_PM3_PATH)."
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"El cliente de la Proxmark3 no respondió en {timeout:.0f} s.") from exc
        return strip_ansi(result.stdout + result.stderr)

    return run


def parse_hf_search(output: str) -> CardIdentity | None:
    """Interpreta la salida de `hf search` (ISO 14443-A)."""
    text = strip_ansi(output)
    uid = _UID_RE.search(text)
    if not uid:
        return None
    atqa = _ATQA_RE.search(text)
    sak = _SAK_RE.search(text)
    atqa_hex = (atqa.group(1) + atqa.group(2)).upper() if atqa else None
    sak_hex = sak.group(1).upper() if sak else None

    card_type = CardType.UNKNOWN
    if sak_hex:
        card_type = detect_card_type(atqa_hex or "", sak_hex)
        if card_type is CardType.UNKNOWN:
            if sak_hex == "09":
                card_type = CardType.MIFARE_MINI
            elif sak_hex == "00":
                card_type = CardType.MIFARE_ULTRALIGHT
            elif int(sak_hex, 16) & 0x20:
                card_type = CardType.ISO14443_4
    lowered = text.lower()
    if card_type is CardType.UNKNOWN:
        if "mifare classic 1k" in lowered:
            card_type = CardType.MIFARE_CLASSIC_1K
        elif "mifare classic 4k" in lowered:
            card_type = CardType.MIFARE_CLASSIC_4K
        elif "ultralight" in lowered or "ntag" in lowered:
            card_type = CardType.MIFARE_ULTRALIGHT

    magic = _MAGIC_RE.search(text)
    return CardIdentity(
        uid=uid.group(1).replace(" ", "").lower(),
        atqa=atqa_hex,
        sak=sak_hex,
        card_type=card_type,
        magic=magic.group(1).strip() if magic else None,
    )


def parse_lf_search(output: str) -> CardIdentity | None:
    """Interpreta la salida de `lf search` (125 kHz)."""
    text = strip_ansi(output)
    lowered = text.lower()
    if "no known 125/134 khz tags found" in lowered and "chipset detection" not in lowered:
        return None

    em = re.search(r"EM ?410x ID\s*[:.]?\s*([0-9A-Fa-f]{10})", text)
    if em:
        card_type = CardType.EM4100
        uid = em.group(1)
    else:
        hid = re.search(r"HID Prox.*?raw\s*[:.]?\s*([0-9A-Fa-f]{6,})", text, re.IGNORECASE)
        if hid or "valid hid prox" in lowered:
            card_type = CardType.HID_PROX
            uid = hid.group(1) if hid else "hid"
        elif "t55xx" in lowered or "t5577" in lowered:
            card_type = CardType.T5577
            uid = "t5577"
        else:
            return None
    # Una T5577 puede estar programada para comportarse como EM4100:
    # se informa del chip real para que la ficha lo tenga en cuenta.
    magic = "Chip T55xx (regrabable)" if ("t55xx" in lowered and card_type is not CardType.T5577) else None
    return CardIdentity(uid=uid.lower(), card_type=card_type, magic=magic)


class Proxmark3Device(NFCDevice):
    """Proxmark3 (Easy u otra) a través del cliente Iceman."""

    def __init__(self, runner: Runner | None = None, *, path: str | None = None, port: str | None = None):
        if runner is None:
            path = path or os.environ.get("KEYFORGE_PM3_PATH", "proxmark3")
            port = port or os.environ.get("KEYFORGE_PM3_PORT", "")
            if not port:
                raise RuntimeError("Falta KEYFORGE_PM3_PORT (puerto de la Proxmark3, p. ej. COM5).")
            runner = make_subprocess_runner(path, port)
        self._run = runner
        # El cliente no mantiene sesión entre comandos: se recuerda la clave
        # que abrió cada sector y se pasa en cada lectura o escritura.
        self._sector_auth: dict[int, tuple[bytes, str]] = {}

    # --- conexión ---------------------------------------------------------
    def connect(self) -> None:
        out = self._run("hw ping").lower()
        if "( ok )" not in out and ("error" in out or "cannot" in out or "failed" in out):
            raise RuntimeError(f"La Proxmark3 no responde: {out.strip()[:200]}")

    def disconnect(self) -> None:
        self._sector_auth.clear()

    def release_card(self) -> None:
        self._sector_auth.clear()

    # --- reconocimiento -----------------------------------------------------
    def poll(self) -> CardIdentity | None:
        identity = parse_hf_search(self._run("hf search"))
        if identity is None:
            identity = parse_lf_search(self._run("lf search"))
        if identity is not None and identity.card_type.is_low_frequency is False:
            self._sector_auth.clear()
        return identity

    # --- MIFARE Classic -------------------------------------------------
    @staticmethod
    def _key_flag(key_type: str) -> str:
        return "-b" if key_type.upper() == "B" else "-a"

    def authenticate(self, sector: int, key: bytes, key_type: str = "A") -> bool:
        block = sector * 4 if sector < 32 else 128 + (sector - 32) * 16
        out = self._run(f"hf mf rdbl --blk {block} {self._key_flag(key_type)} -k {key.hex()}")
        if _BLOCK_RE.search(out):
            self._sector_auth[sector] = (key, key_type)
            return True
        return False

    def _auth_for_block(self, block: int) -> tuple[bytes, str]:
        sector = block // 4 if block < 128 else 32 + (block - 128) // 16
        if sector not in self._sector_auth:
            raise RuntimeError(f"Sector {sector} sin autenticar")
        return self._sector_auth[sector]

    def read_block(self, block: int) -> bytes:
        key, key_type = self._auth_for_block(block)
        out = self._run(f"hf mf rdbl --blk {block} {self._key_flag(key_type)} -k {key.hex()}")
        match = _BLOCK_RE.search(out)
        if not match:
            raise RuntimeError(f"No se pudo leer el bloque {block}")
        return bytes.fromhex(match.group(1).replace(" ", ""))

    def write_block(self, block: int, data: bytes) -> None:
        if len(data) != 16:
            raise ValueError("Un bloque MIFARE Classic tiene 16 bytes")
        key, key_type = self._auth_for_block(block)
        flag = self._key_flag(key_type)
        force = " --force" if block == 0 else ""
        out = self._run(f"hf mf wrbl --blk {block} {flag} -k {key.hex()} -d {data.hex()}{force}").lower()
        if "( ok )" not in out and "(ok)" not in out:
            raise RuntimeError(f"No se pudo escribir el bloque {block}")
