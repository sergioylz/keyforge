from keyforge.attacks.known_keys import KNOWN_KEYS, try_known_keys


def test_returns_first_matching_key():
    def authenticate_fn(sector: int, key: bytes, key_type: str) -> bool:
        return key == KNOWN_KEYS[1]

    assert try_known_keys(authenticate_fn, sector=3) == KNOWN_KEYS[1]


def test_returns_none_when_no_key_matches():
    def authenticate_fn(sector: int, key: bytes, key_type: str) -> bool:
        return False

    assert try_known_keys(authenticate_fn, sector=0) is None


def test_tries_both_key_types_before_giving_up():
    attempts: list[tuple[bytes, str]] = []

    def authenticate_fn(sector: int, key: bytes, key_type: str) -> bool:
        attempts.append((key, key_type))
        return False

    try_known_keys(authenticate_fn, sector=0)

    # cada clave se prueba como A y como B
    assert len(attempts) == len(KNOWN_KEYS) * 2
    assert {key_type for _, key_type in attempts} == {"A", "B"}


def test_stops_at_first_success_without_trying_remaining_keys():
    attempts: list[bytes] = []

    def authenticate_fn(sector: int, key: bytes, key_type: str) -> bool:
        attempts.append(key)
        return key == KNOWN_KEYS[0]

    try_known_keys(authenticate_fn, sector=0)

    # se detiene en la primera clave (probada como A), no sigue con el resto
    assert attempts == [KNOWN_KEYS[0]]
