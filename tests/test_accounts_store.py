from datetime import datetime, timedelta, timezone

from security_agent import auth, store


def _account(email="alice@example.com"):
    return store.add_account(email, auth.hash_password("motdepasse-alice"))


def test_add_and_get_account_by_email_is_case_insensitive():
    acc = _account("Alice@Example.com")
    assert acc.id is not None
    found = store.get_account_by_email("alice@example.com")
    assert found is not None and found.id == acc.id
    assert store.get_account_by_id(acc.id).email == "alice@example.com"


def test_account_password_stored_hashed():
    acc = _account()
    assert acc.password_hash != "motdepasse-alice"
    assert auth.verify_password("motdepasse-alice", acc.password_hash)


def test_api_key_add_lookup_revoke_and_list():
    acc = _account()
    h = auth.hash_secret("cle-secrete")
    k = store.add_api_key(acc.id, h, label="poste")
    assert store.get_api_key_by_hash(h).id == k.id
    assert [x.id for x in store.get_api_keys_for_account(acc.id)] == [k.id]
    assert store.revoke_api_key(k.id) is True
    assert store.get_api_key_by_hash(h).revoked_at is not None
    assert store.get_api_keys_for_account(acc.id)[0].revoked_at is not None


def test_revoke_api_key_of_other_account_is_refused():
    acc = _account()
    other = _account("bob@example.com")
    k = store.add_api_key(acc.id, auth.hash_secret("cle-bob"))
    assert store.revoke_api_key(k.id, account_id=other.id) is False
    assert store.get_api_key_by_hash(auth.hash_secret("cle-bob")).revoked_at is None


def test_session_add_get_delete():
    acc = _account()
    th = auth.hash_secret("session-token")
    expires = datetime.now(timezone.utc) + timedelta(hours=8)
    s = store.add_session(acc.id, th, expires)
    assert store.get_session_by_hash(th).id == s.id
    store.delete_session(th)
    assert store.get_session_by_hash(th) is None


def test_invitation_add_lookup_and_mark_used():
    admin = _account("admin@example.com")
    ch = auth.hash_secret("code-invitation")
    expires = datetime.now(timezone.utc) + timedelta(days=7)
    inv = store.add_invitation(ch, created_by=admin.id, expires_at=expires)
    assert store.get_invitation_by_hash(ch).id == inv.id
    assert [i.id for i in store.get_all_invitations()] == [inv.id]
    client = _account("client@example.com")
    store.mark_invitation_used(ch, client.id)
    used = store.get_invitation_by_hash(ch)
    assert used.used_at is not None and used.used_by == client.id


def test_consume_invitation_is_single_use_and_creates_account():
    ch = auth.hash_secret("code-conso")
    expires = datetime.now(timezone.utc) + timedelta(days=1)
    store.add_invitation(ch, created_by=None, expires_at=expires)
    acc = store.consume_invitation(ch, "Conso@Example.com", auth.hash_password("pw-conso"))
    assert acc is not None and acc.email == "conso@example.com"
    inv = store.get_invitation_by_hash(ch)
    assert inv.used_at is not None and inv.used_by == acc.id
    assert store.consume_invitation(ch, "autre@example.com", auth.hash_password("pw")) is None
