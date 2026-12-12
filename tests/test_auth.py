from security_agent import auth


def test_hash_password_is_not_plaintext_and_is_salted():
    h1 = auth.hash_password("correct horse battery staple")
    h2 = auth.hash_password("correct horse battery staple")
    assert "correct horse battery staple" not in h1
    assert h1.startswith("scrypt$")
    assert h1 != h2  # sel aléatoire


def test_verify_password_accepts_correct_and_rejects_wrong():
    stored = auth.hash_password("s3cret-password")
    assert auth.verify_password("s3cret-password", stored) is True
    assert auth.verify_password("wrong-password", stored) is False


def test_verify_password_rejects_malformed_hash():
    assert auth.verify_password("x", "not-a-hash") is False
    assert auth.verify_password("x", "") is False


def test_generate_secret_is_long_and_unique():
    s1 = auth.generate_secret()
    s2 = auth.generate_secret()
    assert len(s1) >= 32
    assert s1 != s2


def test_hash_secret_is_deterministic_sha256_hex():
    h = auth.hash_secret("ma-cle")
    assert len(h) == 64
    int(h, 16)  # hexadécimal valide
    assert h == auth.hash_secret("ma-cle")
    assert h != "ma-cle"


def test_session_ttl_hours_constant():
    assert auth.SESSION_TTL_HOURS == 8
