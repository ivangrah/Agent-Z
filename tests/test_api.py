from fastapi.testclient import TestClient

from security_agent.api import create_app


def test_status_ok_without_auth(monkeypatch):
    monkeypatch.delenv("API_KEYS", raising=False)
    app = create_app()
    c = TestClient(app)
    r = c.get("/api/v1/status")
    assert r.status_code == 200
    assert r.json() == {"data": {"status": "ok", "version": "1.0.0"}}


def test_status_accessible_without_configured_keys(monkeypatch):
    monkeypatch.delenv("API_KEYS", raising=False)
    app = create_app()
    c = TestClient(app)
    r = c.get("/api/v1/status")
    assert r.status_code == 200
    assert r.json() == {"data": {"status": "ok", "version": "1.0.0"}}


def test_status_401_without_key_when_keys_configured(monkeypatch):
    monkeypatch.setenv("API_KEYS", "secret")
    app = create_app()
    c = TestClient(app)
    r = c.get("/api/v1/status")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthorized"


def test_status_200_with_valid_key(monkeypatch):
    monkeypatch.setenv("API_KEYS", "secret")
    app = create_app()
    c = TestClient(app)
    r = c.get("/api/v1/status", headers={"X-API-Key": "secret"})
    assert r.status_code == 200
    assert r.json() == {"data": {"status": "ok", "version": "1.0.0"}}


def test_create_project_success(tmp_path):
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/projects", json={"path": str(tmp_path), "name": "p1"})
    assert r.status_code == 201
    body = r.json()
    assert body["data"]["path"] == str(tmp_path)
    assert body["data"]["name"] == "p1"


def test_create_project_missing_path():
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/projects", json={"name": "x"})
    assert r.status_code == 422
    assert "error" in r.json()
    assert r.json()["error"]["code"] == "bad_request"


def test_create_project_body_not_object():
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/projects", json=[1, 2])
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "bad_request"


def test_create_project_path_wrong_type():
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/projects", json={"path": 123})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "bad_request"


def test_create_project_name_not_string(tmp_path):
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/projects", json={"path": str(tmp_path), "name": 123})
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "bad_request"


def test_create_project_duplicate_path_normalized(tmp_path):
    app = create_app()
    c = TestClient(app)
    r1 = c.post("/api/v1/projects", json={"path": str(tmp_path)})
    assert r1.status_code == 201
    r2 = c.post("/api/v1/projects", json={"path": str(tmp_path) + "/"})
    assert r2.status_code == 409
    assert r2.json()["error"]["code"] == "duplicate"


def test_create_project_duplicate_name(tmp_path):
    app = create_app()
    c = TestClient(app)
    r1 = c.post("/api/v1/projects", json={"path": str(tmp_path), "name": "p1"})
    assert r1.status_code == 201
    sub = tmp_path / "sub"
    sub.mkdir()
    r2 = c.post("/api/v1/projects", json={"path": str(sub), "name": "p1"})
    assert r2.status_code == 409
    assert r2.json()["error"]["code"] == "duplicate"


def test_get_finding_invalid_id_type():
    app = create_app()
    c = TestClient(app)
    r = c.get("/api/v1/findings/abc")
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "bad_request"


def test_create_project_path_not_found():
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/projects", json={"path": "/no/such/dir/xyz"})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "path_not_found"


def test_create_project_not_a_directory(tmp_path):
    f = tmp_path / "f.txt"
    f.write_text("x")
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/projects", json={"path": str(f)})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "not_a_directory"


def test_create_project_duplicate(tmp_path):
    app = create_app()
    c = TestClient(app)
    r1 = c.post("/api/v1/projects", json={"path": str(tmp_path), "name": "p1"})
    assert r1.status_code == 201
    r2 = c.post("/api/v1/projects", json={"path": str(tmp_path), "name": "p2"})
    assert r2.status_code == 409
    assert r2.json()["error"]["code"] == "duplicate"


def test_get_projects(tmp_path):
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/projects", json={"path": str(tmp_path)})
    assert r.status_code == 201
    r = c.get("/api/v1/projects")
    assert r.status_code == 200
    assert r.json()["data"][0]["path"] == str(tmp_path)


def test_get_findings_meta_total():
    app = create_app()
    c = TestClient(app)
    r = c.get("/api/v1/findings")
    assert r.status_code == 200
    body = r.json()
    assert "data" in body and "meta" in body
    assert body["meta"]["total"] == len(body["data"])


def test_get_finding_by_id_and_404():
    from security_agent import store
    f = store.add_finding("rule_x", None, "src.log", 3, "snippet", "msg", "high", {})
    app = create_app()
    c = TestClient(app)
    r = c.get(f"/api/v1/findings/{f.id}")
    assert r.status_code == 200
    assert r.json()["data"]["id"] == f.id
    r = c.get("/api/v1/findings/99999")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"


def test_get_recommendations():
    from security_agent import store
    f = store.add_finding("r", None, "s", None, "sn", "m", "medium", {})
    store.add_recommendation(f.id, "rec content")
    app = create_app()
    c = TestClient(app)
    r = c.get("/api/v1/recommendations")
    assert r.status_code == 200
    data = r.json()["data"]
    assert len(data) == 1
    assert data[0]["content"] == "rec content"
