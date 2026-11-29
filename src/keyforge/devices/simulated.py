"""Lector y cerradura simulados: modo demo de KeyForge sin hardware.

`--device sim` (o KEYFORGE_DEVICE=sim) sustituye el ACR122U por una «mesa de
pruebas» con tarjetas de ejemplo que se ponen y se quitan desde la GUI. Sirve
para que cualquiera pruebe la herramienta entera sin lector ni tarjetas, y
para preparar la demo. Las tarjetas se comportan como las reales en lo que
KeyForge usa: claves por sector (A y B), bits de acceso, bloque 0 escribible
solo en las magic, y comandos DESFire.

Todo vive en memoria: al cerrar la GUI, las tarjetas vuelven a su estado
inicial.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from keyforge.core.models import CardIdentity, CardType
from keyforge.devices.base import NFCDevice

FF = bytes.fromhex("ffffffffffff")
MAD_KEY = bytes.fromhex("a0a1a2a3a4a5")
NDEF_KEY = bytes.fromhex("d3f7d3f7d3f7")
PRIVATE_KEY_A = bytes.fromhex("4b3f9a12c0de")
PRIVATE_KEY_B = bytes.fromhex("77e1c45d09b2")

FACTORY_BITS = bytes.fromhex("ff078069")
SECURE_BITS = bytes.fromhex("78778800")   # A lee; B escribe y administra
NDEF_BITS = bytes.fromhex("7f078840")

ATR_CLASSIC_1K = "3b8f8001804f0ca000000306030001000000006a"
ATR_ISO14443_4 = "3b8180018080"


def _value_block(value: int, addr: int) -> bytes:
    v = value.to_bytes(4, "little", signed=True)
    nv = bytes(x ^ 0xFF for x in v)
    return v + nv + v + bytes([addr, addr ^ 0xFF, addr, addr ^ 0xFF])


def _block0(uid: bytes) -> bytes:
    bcc = uid[0] ^ uid[1] ^ uid[2] ^ uid[3]
    return uid + bytes([bcc, 0x08, 0x04, 0x00]) + bytes.fromhex("6263646566676869")


@dataclass
class SimCard:
    name: str
    label: str
    uid: str
    card_type: CardType
    magic: str | None = None
    blocks: dict[int, bytes] = field(default_factory=dict)
    keys: dict[int, dict[str, bytes]] = field(default_factory=dict)  # sector -> {"A","B"}
    apdu: str | None = None  # "desfire" | "payment"
    desfire_apps: dict | None = None  # AID -> aplicación (ver _desfire_with_apps)
    desfire_master: tuple[str, bytes] = ("DES", bytes(8))  # clave maestra de tarjeta (de fábrica)

    @property
    def atr(self) -> str:
        return ATR_CLASSIC_1K if self.card_type is CardType.MIFARE_CLASSIC_1K else ATR_ISO14443_4

    def identity(self) -> CardIdentity:
        return CardIdentity(uid=self.uid, atr=self.atr, card_type=self.card_type, magic=self.magic)


def _classic(name, label, uid_hex, *, magic=None, sector_setup=None) -> SimCard:
    """Classic 1K de fábrica; `sector_setup(card)` personaliza sectores."""
    card = SimCard(name, label, uid_hex, CardType.MIFARE_CLASSIC_1K, magic=magic)
    for s in range(16):
        card.keys[s] = {"A": FF, "B": FF}
        for i in range(3):
            card.blocks[s * 4 + i] = bytes(16)
        card.blocks[s * 4 + 3] = FF + FACTORY_BITS + FF
    card.blocks[0] = _block0(bytes.fromhex(uid_hex))
    if sector_setup:
        sector_setup(card)
    return card


def _set_sector(card: SimCard, s: int, key_a: bytes, bits: bytes, key_b: bytes) -> None:
    card.keys[s] = {"A": key_a, "B": key_b}
    card.blocks[s * 4 + 3] = key_a + bits + key_b


def _wallet(card: SimCard) -> None:
    card.blocks[4] = _value_block(500, 4)          # saldo en sector 1, permisos de fábrica
    card.blocks[5] = b"KeyForge demo   "
    for s in range(2, 16):
        _set_sector(card, s, PRIVATE_KEY_A, SECURE_BITS, PRIVATE_KEY_B)
        card.blocks[s * 4] = bytes(range(s, s + 16))


def _ndef(card: SimCard) -> None:
    # MAD v1: sector 1 = NDEF (AID 0x03E1); bit DA en el byte de propósito general
    card.blocks[1] = bytes([0x00, 0x01, 0xE1, 0x03]) + bytes(12)
    card.blocks[2] = bytes(16)
    _set_sector(card, 0, MAD_KEY, bytes.fromhex("787788c1"), FF)
    url = b"u-tad.com"
    record = bytes([0xD1, 0x01, 1 + len(url), ord("U"), 0x02]) + url
    tlv = bytes([0x03, len(record)]) + record + bytes([0xFE])
    tlv += bytes(48 - len(tlv))
    for i in range(3):
        card.blocks[4 + i] = tlv[i * 16:(i + 1) * 16]
    _set_sector(card, 1, NDEF_KEY, NDEF_BITS, FF)


def _desfire_with_apps() -> dict:
    """DESFire de un club ficticio, configurada con errores típicos:
    una aplicación deja listar y leer ficheros sin clave (socio, saldo,
    historial que además se puede escribir) y otra está bien cerrada."""

    def rights(read, write, rw, change):
        return bytes([(rw << 4) | change, (read << 4) | write])

    socio = b"Club KeyForge - socio 0042".ljust(32, b"\x00")
    historial = [b"2026-11-20 +20.0", b"2026-11-27 -4.50"]
    return {
        "A1B2C3": {
            "ks": 0x0B, "keys": 0x83, "versions": [0, 0, 0],
            "files": {
                0: {"type": 0x00, "comm": 0x00, "rights": rights(0xE, 1, 0, 0),
                    "rest": len(socio).to_bytes(3, "little"), "content": socio},
                1: {"type": 0x02, "comm": 0x00, "rights": rights(0xE, 1, 1, 0),
                    "rest": (0).to_bytes(4, "little") + (10000).to_bytes(4, "little") + bytes(4) + b"\x00",
                    "value": 1500},
                2: {"type": 0x00, "comm": 0x03, "rights": rights(1, 1, 1, 0),
                    "rest": (64).to_bytes(3, "little"), "content": bytes(64)},
                3: {"type": 0x04, "comm": 0x00, "rights": rights(0xE, 0xE, 0, 0),
                    "rest": (16).to_bytes(3, "little") + (10).to_bytes(3, "little") + len(historial).to_bytes(3, "little"),
                    "content": b"".join(historial)},
            },
        },
        "C0FFEE": {"ks": 0x09, "keys": 0x82, "versions": [3, 2], "files": None},
    }


def default_catalog() -> dict[str, SimCard]:
    cards = [
        _classic("fabrica", "Llavero Classic de fábrica", "5a3c9e21"),
        _classic("monedero", "Tarjeta monedero (sistema mal configurado)", "9f01aa22", sector_setup=_wallet),
        _classic("cuid", "Llavero magic CUID vacío (destino de clonado)", "1c3c76a9", magic="Gen 2 / CUID"),
        _classic("ndef", "Tarjeta NFC con una URL (MAD + NDEF)", "e2b4c618", sector_setup=_ndef),
        SimCard("desfire", "DESFire EV1 de fábrica", "04112233445566", CardType.ISO14443_4, apdu="desfire"),
        SimCard("desfire-apps", "DESFire EV1 en uso (club con monedero)", "04a1b2c3d4e5f6", CardType.ISO14443_4,
                apdu="desfire", desfire_apps=_desfire_with_apps(),
                desfire_master=("AES", bytes.fromhex("6b3f1d2a9c8e7f504132a1b2c3d4e5f6"))),
        SimCard("pago", "Tarjeta de pago (no se analiza)", "08aabbcc", CardType.ISO14443_4, apdu="payment"),
    ]
    return {c.name: c for c in cards}


class SimulatedDevice(NFCDevice):
    """Lector virtual: la tarjeta «puesta» se elige con `place()`."""

    def __init__(self, initial: str | None = None):
        self.catalog = default_catalog()
        self.current: str | None = initial if initial in self.catalog else None
        self._auth: tuple[int, str] | None = None
        self._desfire_frames: list = []
        self._desfire_app: str | None = None  # aplicación seleccionada (None = nivel de tarjeta)
        self._desfire_auth: dict | None = None  # autenticación en curso

    # --- mesa de pruebas ------------------------------------------------
    def place(self, name: str) -> None:
        if name not in self.catalog:
            raise KeyError(name)
        self.current = name
        self._auth = None

    def remove(self) -> None:
        self.current = None
        self._auth = None

    def cards(self) -> list[dict]:
        return [{"name": c.name, "label": c.label, "uid": c.uid} for c in self.catalog.values()]

    def _card(self) -> SimCard:
        if self.current is None:
            raise RuntimeError("No hay ninguna tarjeta sobre el lector simulado.")
        return self.catalog[self.current]

    # --- NFCDevice ----------------------------------------------------------
    def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    def release_card(self) -> None:
        self._auth = None

    def poll(self) -> CardIdentity | None:
        if self.current is None:
            return None
        return self._card().identity()

    def authenticate(self, sector: int, key: bytes, key_type: str = "A") -> bool:
        if self.current is None:
            return False
        card = self._card()
        if card.card_type is not CardType.MIFARE_CLASSIC_1K or sector not in card.keys:
            return False
        if card.keys[sector].get(key_type.upper()) == bytes(key):
            self._auth = (sector, key_type.upper())
            return True
        self._auth = None
        return False

    def _check(self, block: int) -> SimCard:
        card = self._card()
        if self._auth is None or self._auth[0] != block // 4:
            raise RuntimeError(f"Sector {block // 4} sin autenticar")
        return card

    def _rules(self, card: SimCard, block: int):
        """Permisos del sector según su trailer, como en una tarjeta real."""
        from keyforge.core.analysis import decode_access_bits

        trailer = card.blocks.get((block // 4) * 4 + 3, bytes(16))
        return decode_access_bits(block // 4, trailer)

    def _allowed(self, card: SimCard, block: int, op: str) -> bool:
        acc = self._rules(card, block)
        if not acc.valid or acc.trailer is None:
            return False
        who = self._auth[1]
        if block % 4 == 3:
            rule = acc.trailer.read_access_bits if op == "read" else acc.trailer.write_access_bits
        else:
            b = acc.data_blocks[block % 4]
            rule = b.read if op == "read" else b.write
        return who in rule

    def read_block(self, block: int) -> bytes:
        card = self._check(block)
        if not self._allowed(card, block, "read"):
            raise RuntimeError(f"Lectura del bloque {block} denegada por los bits de acceso")
        data = card.blocks.get(block, bytes(16))
        if block % 4 == 3:
            acc = self._rules(card, block)
            key_b = data[10:16] if acc.trailer and acc.trailer.key_b_readable else bytes(6)
            return bytes(6) + data[6:10] + key_b  # la clave A nunca se puede leer
        return data

    def write_block(self, block: int, data: bytes) -> None:
        card = self._check(block)
        data = bytes(data)
        if len(data) != 16:
            raise ValueError("Un bloque MIFARE Classic tiene 16 bytes")
        if block != 0 and not self._allowed(card, block, "write"):
            raise RuntimeError(f"Escritura del bloque {block} denegada por los bits de acceso")
        if block == 0:
            if not card.magic:
                raise RuntimeError("El bloque 0 no es escribible en esta tarjeta (no es magic)")
            card.uid = data[:4].hex()
        if block % 4 == 3:
            card.keys[block // 4] = {"A": data[:6], "B": data[10:16]}
        card.blocks[block] = data

    # --- APDU (DESFire / tarjetas ISO 14443-4) ------------------------------
    def transceive(self, apdu: bytes | list[int]) -> tuple[bytes, int, int]:
        card = self._card()
        apdu = bytes(apdu)
        if card.apdu == "payment" or card.apdu is None:
            return b"", 0x6E, 0x00
        if apdu[0] != 0x90:
            return b"", 0x6E, 0x00
        ins = apdu[1]
        if ins in (0x0A, 0x1A, 0xAA) or (ins == 0xAF and self._desfire_auth):
            return self._desfire_authenticate(card, ins, apdu[5:-1])
        if ins == 0xAF:
            return self._desfire_frames.pop(0) if self._desfire_frames else (b"", 0x91, 0x1C)
        if card.desfire_apps is not None:
            answer = self._desfire_apps_command(card, ins, apdu[5:-1])
            if answer is not None:
                return answer
        if ins == 0x5A:
            return b"", 0x91, 0x00
        if ins == 0x60:
            hw = bytes([0x04, 0x01, 0x01, 0x01, 0x00, 0x18, 0x05])
            sw = bytes([0x04, 0x01, 0x01, 0x01, 0x04, 0x18, 0x05])
            tail = bytes.fromhex(card.uid) + bytes.fromhex("ba7c000000") + bytes([0x12, 0x21])
            self._desfire_frames = [(sw, 0x91, 0xAF), (tail[:14], 0x91, 0x00)]
            return hw, 0x91, 0xAF
        if ins == 0x45:
            return bytes([0x0F, 0x01]), 0x91, 0x00   # configuración de fábrica, clave DES
        if ins == 0x6A:
            return b"", 0x91, 0x00                     # sin aplicaciones
        if ins == 0x6E:
            return bytes([0x00, 0x0E, 0x00]), 0x91, 0x00
        return b"", 0x91, 0x1C


    def _desfire_authenticate(self, card: SimCard, ins: int, data: bytes):
        """Lado tarjeta de la autenticación DESFire con la clave maestra."""
        import secrets as _secrets

        from keyforge.core.desfire_auth import _aes, _des, cbc_decrypt, cbc_encrypt, rotl

        kind, key = card.desfire_master
        if ins != 0xAF:
            self._desfire_auth = None
            wanted = {0x0A: "DES", 0x1A: "3K3DES", 0xAA: "AES"}[ins]
            if wanted != kind:
                return b"", 0x91, 0xAE
            if kind == "AES":
                fn, n = (lambda dec, b: _aes(key, dec, b)), 16
            else:
                fn, n = (lambda dec, b: _des(key[:8], dec, b)), 8
            rnd_b = _secrets.token_bytes(8 if kind == "DES" else 16)
            ek = _des(key[:8], False, rnd_b) if kind == "DES" else cbc_encrypt(fn, bytes(n), rnd_b)
            self._desfire_auth = {"kind": kind, "fn": fn, "n": n, "rnd_b": rnd_b, "iv": ek[-n:]}
            return ek, 0x91, 0xAF
        st, self._desfire_auth = self._desfire_auth, None
        if st["kind"] == "DES":
            if len(data) != 16:
                return b"", 0x91, 0x7E
            d1, d2 = data[:8], data[8:]
            rnd_a = _des(key[:8], False, d1)
            rnd_b2 = bytes(x ^ y for x, y in zip(_des(key[:8], False, d2), d1))
            if rnd_b2 != rotl(st["rnd_b"]):
                return b"", 0x91, 0xAE
            return _des(key[:8], False, rotl(rnd_a)), 0x91, 0x00
        plain = cbc_decrypt(st["fn"], st["iv"], data)
        rnd_a, rnd_b2 = plain[:16], plain[16:]
        if rnd_b2 != rotl(st["rnd_b"]):
            return b"", 0x91, 0xAE
        return cbc_encrypt(st["fn"], data[-st["n"]:], rotl(rnd_a)), 0x91, 0x00

    def _desfire_apps_command(self, card: SimCard, ins: int, data: bytes):
        """Comandos de aplicaciones y ficheros de una DESFire con datos.
        Devuelve None para lo que se responde igual que en la DESFire vacía."""
        apps = card.desfire_apps
        if ins == 0x5A:
            aid = data[:3][::-1].hex().upper()
            if aid == "000000":
                self._desfire_app = None
                return b"", 0x91, 0x00
            if aid not in apps:
                return b"", 0x91, 0xA0  # aplicación no encontrada
            self._desfire_app = aid
            return b"", 0x91, 0x00
        if ins == 0x6A and self._desfire_app is None:
            return b"".join(bytes.fromhex(a)[::-1] for a in apps), 0x91, 0x00
        if ins == 0x45 and self._desfire_app is None:
            return bytes([0x0B, 0x81]), 0x91, 0x00  # se puede listar; clave maestra AES
        app = apps.get(self._desfire_app) if self._desfire_app else None
        if app is None:
            return None
        if ins == 0x45:
            return bytes([app["ks"], app["keys"]]), 0x91, 0x00
        if ins == 0x64:
            versions = app["versions"]
            return (bytes([versions[data[0]]]), 0x91, 0x00) if data and data[0] < len(versions) else (b"", 0x91, 0x40)
        if ins == 0x6F:
            if not app["ks"] & 0x02 or app["files"] is None:
                return b"", 0x91, 0xAE
            return bytes(app["files"]), 0x91, 0x00
        files = app["files"] or {}
        f = files.get(data[0]) if data else None
        if ins in (0xF5, 0xBD, 0x6C, 0xBB) and f is None:
            return b"", 0x91, 0xF0  # fichero no encontrado
        if ins == 0xF5:
            return bytes([f["type"], f["comm"]]) + f["rights"] + f["rest"], 0x91, 0x00
        if ins in (0xBD, 0x6C, 0xBB):
            read, rw = f["rights"][1] >> 4, f["rights"][0] >> 4
            if 0xE not in (read, rw) or f["comm"] != 0x00:
                return b"", 0x91, 0xAE
            if ins == 0x6C:
                return f["value"].to_bytes(4, "little", signed=True), 0x91, 0x00
            return f["content"], 0x91, 0x00
        return None


class SimulatedLock:
    """Cerradura virtual: confirma cada pulso y los cuenta."""

    def __init__(self) -> None:
        self.pulses = 0

    def setup(self) -> None:
        pass

    def ping(self) -> bool:
        return True

    def open_lock(self) -> bool:
        self.pulses += 1
        return True

    def cleanup(self) -> None:
        pass


def from_env() -> SimulatedDevice:
    """Para la CLI: KEYFORGE_SIM_CARD elige la tarjeta puesta (por defecto, la de fábrica)."""
    return SimulatedDevice(initial=os.environ.get("KEYFORGE_SIM_CARD", "fabrica"))
