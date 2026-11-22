"""Adaptador de la Proxmark3 (cliente Iceman) con salidas grabadas.

No hace falta hardware: el "runner" falso devuelve el texto de
tests/fixtures/pm3/ según el comando, como lo haría el cliente real."""

from pathlib import Path

import pytest

from keyforge.attacks.orchestrator import attack_card
from keyforge.core.cardinfo import profile_for, render_text
from keyforge.core.models import CardType
from keyforge.devices.proxmark3 import Proxmark3Device, parse_hf_search, parse_lf_search

FIX = Path(__file__).parent / "fixtures" / "pm3"


def fixture(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


class FakeClient:
    """Imita al cliente: una tarjeta Classic 1K con la clave de fábrica."""

    def __init__(self, hf="hf_search_classic_gen1a.txt", lf="lf_search_none.txt", good_key="ffffffffffff"):
        self.hf, self.lf, self.good_key = hf, lf, good_key
        self.commands: list[str] = []
        self.blocks: dict[int, str] = {}

    def __call__(self, command: str) -> str:
        self.commands.append(command)
        if command == "hw ping":
            return "[+] Ping sent\n[+] Ping response received in 2 ms and content ( ok )"
        if command == "hf search":
            return fixture(self.hf)
        if command == "lf search":
            return fixture(self.lf)
        if command.startswith("hf mf rdbl"):
            if f"-k {self.good_key}" not in command:
                return fixture("rdbl_fail.txt")
            block = int(command.split("--blk ")[1].split()[0])
            data = self.blocks.get(block, "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F")
            return fixture("rdbl_ok.txt").replace("00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F", data)
        if command.startswith("hf mf wrbl"):
            block = int(command.split("--blk ")[1].split()[0])
            raw = command.split("-d ")[1].split()[0]
            self.blocks[block] = " ".join(raw[i : i + 2] for i in range(0, 32, 2)).upper()
            return fixture("wrbl_ok.txt")
        return ""


def test_parse_hf_classic_with_magic():
    identity = parse_hf_search(fixture("hf_search_classic_gen1a.txt"))
    assert identity.uid == "2ce6e5a9"
    assert identity.atqa == "0004" and identity.sak == "08"
    assert identity.card_type is CardType.MIFARE_CLASSIC_1K
    assert identity.magic == "Gen 1a"


def test_parse_hf_ntag_and_none():
    assert parse_hf_search(fixture("hf_search_ntag.txt")).card_type is CardType.MIFARE_ULTRALIGHT
    assert parse_hf_search(fixture("hf_search_none.txt")) is None


def test_parse_lf_em_on_t55xx_and_none():
    identity = parse_lf_search(fixture("lf_search_em_on_t55xx.txt"))
    assert identity.card_type is CardType.EM4100
    assert identity.uid == "0f00abcdef"
    assert "T55xx" in identity.magic  # avisa de que es una copia en chip regrabable
    assert parse_lf_search(fixture("lf_search_none.txt")) is None


def test_poll_falls_back_to_low_frequency():
    device = Proxmark3Device(FakeClient(hf="hf_search_none.txt", lf="lf_search_em_on_t55xx.txt"))
    identity = device.poll()
    assert identity.card_type is CardType.EM4100
    assert identity.card_type.is_low_frequency


def test_lf_profile_is_defensive():
    profile = profile_for(CardType.EM4100)
    assert any(v.severity == "alta" for v in profile.vulnerabilities)
    assert profile.recommendations
    text = render_text(parse_lf_search(fixture("lf_search_em_on_t55xx.txt")))
    assert "Magic: Chip T55xx" in text


def test_dictionary_attack_works_through_the_proxmark():
    client = FakeClient()
    device = Proxmark3Device(client)
    identity = device.poll()
    dump = attack_card(device, identity, total_sectors=4)
    assert all(s.complete for s in dump.sectors)
    assert any("-k ffffffffffff" in c for c in client.commands)


def test_read_and_write_reuse_the_sector_key():
    client = FakeClient()
    device = Proxmark3Device(client)
    assert device.authenticate(1, bytes.fromhex("ffffffffffff"))
    assert not device.authenticate(2, bytes.fromhex("a0a1a2a3a4a5"))
    data = bytes(range(16, 32))
    device.write_block(5, data)
    assert device.read_block(5) == data
    with pytest.raises(RuntimeError):
        device.read_block(8)  # sector 2 sin autenticar


def test_write_rejects_wrong_length():
    device = Proxmark3Device(FakeClient())
    device.authenticate(1, bytes.fromhex("ffffffffffff"))
    with pytest.raises(ValueError):
        device.write_block(4, b"short")


def test_missing_port_is_explained(monkeypatch):
    monkeypatch.delenv("KEYFORGE_PM3_PORT", raising=False)
    with pytest.raises(RuntimeError, match="KEYFORGE_PM3_PORT"):
        Proxmark3Device()


def test_factory_selects_device(monkeypatch):
    from keyforge.devices.factory import device_name

    monkeypatch.setenv("KEYFORGE_DEVICE", "pm3")
    assert device_name() == "pm3"
    monkeypatch.setenv("KEYFORGE_DEVICE", "otro")
    with pytest.raises(RuntimeError):
        device_name()
