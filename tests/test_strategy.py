import json

from keyforge.ai.report import LLMConfig
from keyforge.ai.strategy import build_messages, collect_facts, findings, plan, render_markdown
from keyforge.core.models import CardDump, CardIdentity, CardType, SectorKeys

FF = bytes.fromhex("ffffffffffff")
PUB = bytes.fromhex("a0a1a2a3a4a5")
PRIV = bytes.fromhex("1234567890ab")
CFG = LLMConfig(api_key="clave-de-prueba", model="m", base_url="https://api.example/v1")


def dump(uid, keys, magic=None):
    identity = CardIdentity(uid=uid, card_type=CardType.MIFARE_CLASSIC_1K, magic=magic)
    return CardDump(identity=identity, sectors=[SectorKeys(i, key_a=k) for i, k in enumerate(keys)])


def test_facts_classify_keys_and_reuse():
    facts = collect_facts([dump("aa", [FF, FF, PUB, None]), dump("bb", [FF, PRIV, None, None], magic="Gen 2")])
    assert facts.cards == 2 and facts.sectors_total == 8
    assert facts.sectors_with_factory_key == 3
    assert facts.sectors_with_public_key == 1
    assert facts.sectors_with_other_key == 1
    assert facts.reused_keys == 1 and facts.reused_factory_key
    assert facts.magic_cards == 1 and facts.cards_fully_open == 0


def test_findings_are_ordered_by_priority():
    found = findings(collect_facts([dump("aa", [FF] * 4), dump("bb", [FF] * 4, magic="Gen 1a")]))
    priorities = [f.priority for f in found]
    assert priorities == sorted(priorities, key=["alta", "media", "informativa"].index)
    titles = {f.title for f in found}
    assert {"Claves de fábrica en uso", "Claves reutilizadas en la flota", "Tarjetas completamente legibles"} <= titles


def test_messages_never_include_uid_or_keys():
    dumps = [dump("2ce6e5a9", [FF, PRIV]), dump("9f01aa22", [FF, PRIV])]
    facts = collect_facts(dumps)
    text = json.dumps(build_messages(facts, findings(facts)), ensure_ascii=False).lower()
    for secret in ("2ce6e5a9", "9f01aa22", "ffffffffffff", "1234567890ab"):
        assert secret not in text


def test_plan_without_ai_still_has_findings():
    result = plan([dump("aa", [FF, FF])], use_ai=False)
    assert result.findings and result.ai_plan is None
    assert "una sola tarjeta" in result.notes[0]


def test_plan_with_ai_uses_the_model_text():
    seen = {}

    def transport(url, headers, payload, timeout):
        seen["payload"] = payload
        return {"choices": [{"message": {"content": "- Cambiar claves de fábrica"}}]}

    result = plan([dump("aa", [FF]), dump("bb", [FF])], config=CFG, transport=transport)
    assert result.ai_plan == "- Cambiar claves de fábrica"
    assert "<datos>" in seen["payload"]["messages"][1]["content"]
    md = render_markdown(result)
    assert "Plan priorizado redactado con IA" in md and "[alta]" in md


def test_plan_survives_api_failure():
    def transport(url, headers, payload, timeout):
        raise OSError("sin red")

    result = plan([dump("aa", [FF])], config=CFG, transport=transport)
    assert result.ai_plan is None and "No se pudo contactar" in result.ai_error
    assert "Plan con IA no disponible" in render_markdown(result)


def test_wallet_and_ndef_content_never_reach_the_model():
    from tests.test_analysis import FACTORY_TRAILER, value_block

    identity = CardIdentity(uid="dd", card_type=CardType.MIFARE_CLASSIC_1K)
    d = CardDump(identity=identity, sectors=[SectorKeys(1, key_a=FF)],
                 raw_blocks={4: value_block(1234), 5: bytes(16), 6: bytes(16), 7: FACTORY_TRAILER})
    facts = collect_facts([d])
    assert facts.wallets == 1 and facts.insecure_wallets == 1
    found = findings(facts)
    assert found[0].title in {"Claves de fábrica en uso", "Monedero modificable con cualquier clave"}
    assert any(f.title == "Monedero modificable con cualquier clave" for f in found)
    text = json.dumps(build_messages(facts, found), ensure_ascii=False)
    assert "1234" not in text and "dd" not in text.replace("datos", "")
