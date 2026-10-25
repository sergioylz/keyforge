import json

import pytest

from keyforge.ai.report import (
    LLMConfig,
    LLMError,
    build_messages,
    llm_config,
    summarize,
)
from keyforge.core.cardinfo import profile_for, render_markdown
from keyforge.core.models import CardIdentity, CardType

CFG = LLMConfig(api_key="clave-de-prueba", model="modelo-x", base_url="https://ejemplo.invalid/v1")


def _transport_returning(text):
    calls = []

    def transport(url, headers, payload, timeout):
        calls.append((url, headers, payload))
        return {"choices": [{"message": {"content": text}}]}

    transport.calls = calls
    return transport


def test_llm_is_disabled_without_key_or_model(monkeypatch):
    monkeypatch.delenv("KEYFORGE_LLM_API_KEY", raising=False)
    monkeypatch.delenv("KEYFORGE_LLM_MODEL", raising=False)
    assert llm_config() is None
    monkeypatch.setenv("KEYFORGE_LLM_API_KEY", "x")
    assert llm_config() is None  # falta el modelo
    monkeypatch.setenv("KEYFORGE_LLM_MODEL", "m")
    assert llm_config().base_url == "https://api.x.ai/v1"


def test_summarize_without_config_raises(monkeypatch):
    monkeypatch.delenv("KEYFORGE_LLM_API_KEY", raising=False)
    with pytest.raises(LLMError):
        summarize(profile_for(CardType.MIFARE_CLASSIC_1K))


def test_prompt_contains_catalog_data_but_never_uid_or_atr():
    msgs = build_messages(profile_for(CardType.MIFARE_CLASSIC_1K))
    text = json.dumps(msgs, ensure_ascii=False)
    assert "MIFARE Classic 1K" in text and "<datos>" in text
    identity = CardIdentity(uid="deadbeef", atr="3b8f80", card_type=CardType.MIFARE_CLASSIC_1K)
    assert identity.uid not in text and identity.atr not in text


def test_summarize_returns_text_and_sends_auth_header_only_in_headers():
    t = _transport_returning("  Riesgo alto, migrar.  ")
    out = summarize(profile_for(CardType.MIFARE_CLASSIC_1K), config=CFG, transport=t)
    assert out == "Riesgo alto, migrar."
    url, headers, payload = t.calls[0]
    assert url == "https://ejemplo.invalid/v1/chat/completions"
    assert headers["Authorization"] == "Bearer clave-de-prueba"
    assert "clave-de-prueba" not in json.dumps(payload)


def test_long_answers_are_truncated():
    t = _transport_returning("a" * 5000)
    assert len(summarize(profile_for(CardType.UNKNOWN), config=CFG, transport=t)) == 1500


@pytest.mark.parametrize("bad", [{}, {"choices": []}, {"choices": [{"message": {"content": ""}}]}])
def test_bad_responses_raise_llm_error(bad):
    with pytest.raises(LLMError):
        summarize(profile_for(CardType.UNKNOWN), config=CFG, transport=lambda *a: bad)


def test_network_errors_become_llm_error_without_leaking_the_key():
    def boom(*a):
        raise OSError("sin red")

    with pytest.raises(LLMError) as e:
        summarize(profile_for(CardType.UNKNOWN), config=CFG, transport=boom)
    assert "clave-de-prueba" not in str(e.value)


def test_markdown_includes_ai_section_only_when_given():
    ident = CardIdentity(uid="aa", card_type=CardType.MIFARE_CLASSIC_1K)
    assert "Resumen redactado con IA" not in render_markdown(ident)
    assert "Resumen redactado con IA" in render_markdown(ident, ai_summary="texto")


def test_list_models_returns_sorted_ids_and_sends_only_the_auth_header():
    seen = {}

    def transport(url, headers, timeout):
        seen["url"], seen["headers"] = url, headers
        return {"data": [{"id": "b-modelo"}, {"id": "a-modelo"}]}

    from keyforge.ai.report import list_models

    assert list_models(CFG, transport=transport) == ["a-modelo", "b-modelo"]
    assert seen["url"] == "https://ejemplo.invalid/v1/models"
    assert seen["headers"]["Authorization"] == "Bearer clave-de-prueba"
    assert "KeyForge" in seen["headers"]["User-Agent"]


def test_list_models_without_key_raises(monkeypatch):
    monkeypatch.delenv("KEYFORGE_LLM_API_KEY", raising=False)
    from keyforge.ai.report import list_models

    with pytest.raises(LLMError):
        list_models()


@pytest.mark.parametrize("code,fragment", [(401, "clave"), (404, "BASE_URL"), (403, "permiso"), (500, "servidor")])
def test_http_errors_show_status_and_hint_but_not_the_body(code, fragment):
    import io
    import urllib.error

    from keyforge.ai.report import list_models

    def transport(url, headers, timeout):
        raise urllib.error.HTTPError(url, code, "x", {}, io.BytesIO(b"Incorrect API key: clave-de-prueba"))

    with pytest.raises(LLMError) as e:
        list_models(CFG, transport=transport)
    msg = str(e.value)
    assert f"HTTP {code}" in msg and fragment in msg
    assert "clave-de-prueba" not in msg  # el mensaje del servidor llega con la clave ocultada
    assert "***" in msg


def test_reasoning_models_get_more_tokens_and_low_effort_but_others_do_not():
    t = _transport_returning("ok")
    oss = LLMConfig(api_key="k", model="openai/gpt-oss-20b", base_url="https://x.invalid/v1")
    summarize(profile_for(CardType.UNKNOWN), config=oss, transport=t)
    payload = t.calls[0][2]
    assert payload["reasoning_effort"] == "low" and payload["max_tokens"] >= 1000

    t2 = _transport_returning("ok")
    summarize(profile_for(CardType.UNKNOWN), config=CFG, transport=t2)
    assert "reasoning_effort" not in t2.calls[0][2]


@pytest.mark.parametrize("code,fragment", [(401, "clave"), (404, "BASE_URL"), (403, "permiso"), (500, "servidor")])
def test_http_errors_show_status_and_hint_but_not_the_body(code, fragment):
    import io
    import urllib.error

    from keyforge.ai.report import list_models

    def transport(url, headers, timeout):
        raise urllib.error.HTTPError(url, code, "x", {}, io.BytesIO(b"Incorrect API key: clave-de-prueba"))

    with pytest.raises(LLMError) as e:
        list_models(CFG, transport=transport)
    msg = str(e.value)
    assert f"HTTP {code}" in msg and fragment in msg
    assert "clave-de-prueba" not in msg


@pytest.mark.parametrize("code,fragment", [(401, "clave"), (404, "BASE_URL"), (403, "permiso"), (500, "servidor")])
def test_http_errors_show_status_and_hint_but_not_the_body(code, fragment):
    import io
    import urllib.error

    from keyforge.ai.report import list_models

    def transport(url, headers, timeout):
        raise urllib.error.HTTPError(url, code, "x", {}, io.BytesIO(b"Incorrect API key: clave-de-prueba"))

    with pytest.raises(LLMError) as e:
        list_models(CFG, transport=transport)
    msg = str(e.value)
    assert f"HTTP {code}" in msg and fragment in msg
    assert "clave-de-prueba" not in msg
