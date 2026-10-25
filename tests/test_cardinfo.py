from keyforge.core.cardinfo import profile_for, render_markdown, render_text
from keyforge.core.models import CardIdentity, CardType


def _id(card_type):
    return CardIdentity(uid="aabbccdd", atr="3b00", card_type=card_type)


def test_every_known_type_has_a_profile_with_recommendations():
    for t in CardType:
        p = profile_for(t)
        assert p.name and p.recommendations


def test_classic_profile_lists_vulnerabilities_and_mitigations():
    p = profile_for(CardType.MIFARE_CLASSIC_1K)
    assert p.vulnerabilities
    assert any("UID" in r for r in p.recommendations)


def test_unknown_type_returns_generic_profile_without_vulnerabilities():
    p = profile_for(CardType.UNKNOWN)
    assert not p.vulnerabilities


def test_text_and_markdown_contain_uid_and_sections():
    identity = _id(CardType.MIFARE_ULTRALIGHT)
    assert "aabbccdd" in render_text(identity)
    md = render_markdown(identity, extra_notes=["nota de prueba"])
    assert "## Vulnerabilidades conocidas" in md
    assert "## Qué hacer" in md
    assert "nota de prueba" in md


def test_ficha_is_exposed_in_status_json():
    from dataclasses import asdict

    assert asdict(profile_for(CardType.ISO14443_4))["name"]
