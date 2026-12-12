from fastapi.testclient import TestClient


def test_scan_without_projects():
    from security_agent.api import create_app
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/scan")
    assert r.status_code == 200
    assert r.json()["data"] == {"scanned_projects": [], "findings_count": 0, "recommendations_count": 0}


def test_scan_project_and_log(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a.py").write_text("API_KEY = 'abc'\nprint('x')\n")
    log = tmp_path / "app.log"
    log.write_text("401 Unauthorized\n" * 5 + "UNION SELECT 1\n")
    monkeypatch.setenv("LOG_PATHS", str(log))
    from security_agent import store
    store.add_project(str(proj))
    from security_agent.api import create_app
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/scan")
    assert r.status_code == 200
    data = r.json()["data"]
    assert data["scanned_projects"] == [str(proj)]
    # a.py: secret_in_code + debug_leftover ; log: brute_force group (5x401) + sql_injection
    assert data["findings_count"] == 4
    assert data["recommendations_count"] == 0


def test_scan_idempotent(tmp_path):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a.py").write_text("API_KEY = 'abc'\n")
    from security_agent import store
    store.add_project(str(proj))
    from security_agent.api import create_app
    app = create_app()
    c = TestClient(app)
    r1 = c.post("/api/v1/scan").json()["data"]
    r2 = c.post("/api/v1/scan").json()["data"]
    assert r1["findings_count"] == r2["findings_count"] == 1


def test_scan_with_llm_recommendations(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a.py").write_text("API_KEY = 'abc'\n")
    monkeypatch.setenv("LOG_PATHS", "")
    from security_agent import store
    store.add_project(str(proj))
    import security_agent.llm as llm_mod
    monkeypatch.setattr(llm_mod, "recommend_for_finding", lambda f, s: f"rec {f.rule}")
    from security_agent.api import create_app
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/scan").json()["data"]
    assert r["findings_count"] == 1
    assert r["recommendations_count"] == 1


def test_scan_brute_force_details_include_account_ip(tmp_path, monkeypatch):
    log = tmp_path / "app.log"
    with open(str(log), "w") as f:
        for _ in range(5):
            f.write("401 Unauthorized user=admin ip=10.0.0.1\n")
    monkeypatch.setenv("LOG_PATHS", str(log))
    from security_agent import store
    store.add_project(str(tmp_path))
    from security_agent.api import create_app
    app = create_app()
    c = TestClient(app)
    r = c.post("/api/v1/scan")
    data = r.json()["data"]
    assert data["findings_count"] == 1
    f = store.get_findings()[0]
    assert f.rule == "brute_force"
    assert f.details is not None
    assert f.details.get("account") == "admin"
    assert f.details.get("ip") == "10.0.0.1"


def test_scan_caps_recommendations_per_scan(monkeypatch):
    from fastapi.testclient import TestClient
    from security_agent import store
    import security_agent.llm as llm_mod
    from security_agent.api import create_app

    monkeypatch.setenv("LOG_PATHS", "")
    for _ in range(25):
        store.add_finding("r", None, "s", None, "sn", "m", "medium", {})
    monkeypatch.setattr(llm_mod, "recommend_for_finding", lambda f, s: "rec")
    c = TestClient(create_app())
    data = c.post("/api/v1/scan").json()["data"]
    assert data["recommendations_count"] == 20
