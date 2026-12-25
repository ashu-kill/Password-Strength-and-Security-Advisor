import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
os.environ["ADVISOR_DB"] = os.path.join(tempfile.mkdtemp(), "t.db")
import pytest
import analyzer, secret_box
from app import app

COMMON = analyzer.load_common_passwords()


def test_common_password_is_weak():
    r = analyzer.analyze("password123", COMMON)
    assert r["is_common"] and r["label"] == "Weak" and r["score"] <= 10


def test_short_lowercase_is_weak():
    assert analyzer.analyze("monkeyz", COMMON)["label"] == "Weak"


def test_long_mixed_is_strong():
    assert analyzer.analyze("T7#kLm9$wQz2!pXe", COMMON)["label"] == "Strong"


def names(pw, words=()):
    return {n for n, _, _ in analyzer.find_patterns(pw, words, COMMON)}


def test_pattern_engine():
    assert {"Repeated characters", "Sequence", "Personal word"} <= names("Rahul1234aaa", ["rahul"])
    assert "Keyboard walk" in names("Xqwerty9!")
    assert "Leetspeak" in names("Dr4g0nLord") or "Common word" in names("Dr4g0nLord")
    assert "Common keyword" in names("P@ssw0rd!")
    assert "Year" in names("Blue1999moon")
    assert "Date format" in names("x15082001y")
    assert "Repeated block" in names("abcabcXy")


def test_clean_password_has_no_patterns():
    assert names("vT8#qLm2$zRw9!pK") == set()


def test_attack_vectors_and_charts():
    r = analyzer.analyze("T7#kLm9$wQz2!pXe", COMMON)
    assert len(r["vectors"]) == 5 and len(r["forecast"]) == 11 and len(r["radar"]) == 5
    assert r["composition"]["Symbols"] == 3
    listed = analyzer.analyze("password123", COMMON)
    assert listed["vectors"][0]["time"] == "instantly"


def test_shannon_entropy():
    assert analyzer.shannon_per_char("aaaa") == 0
    assert analyzer.shannon_per_char("abcd") == 2.0


def test_ngram_model_needs_training():
    from ngram_model import NGramModel
    m = NGramModel()
    assert m.assess("hello")["trained"] is False
    m.train(["password", "passw0rd", "letmein"] * 4000)
    assert m.ready and m.assess("password")["flag"] is True
    assert m.assess("vT8#qLm2$zRw")["flag"] is False


def test_recommendations_are_strong():
    import recommend
    for _, pw in recommend.suggest("monkey"):
        assert analyzer.analyze(pw, COMMON)["score"] >= 70


def test_entropy_grows_with_length():
    assert analyzer.entropy_bits("Ab1!Ab1!Ab1!") > analyzer.entropy_bits("Ab1!")


def test_crack_time_cap():
    assert analyzer.crack_time(200) == "more than a billion years"


def test_aes_round_trip_and_wrong_key():
    t = secret_box.hide("meet at 5", "pass-phrase")
    assert secret_box.reveal(t, "pass-phrase") == "meet at 5"
    with pytest.raises(ValueError):
        secret_box.reveal(t, "wrong")


def test_same_message_gives_different_output():
    assert secret_box.hide("hi", "k") != secret_box.hide("hi", "k")


@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


def test_api_check(client):
    r = client.post("/api/check", json={"password": "Qwerty123"})
    assert r.get_json()["label"] in ("Weak", "Medium")


def test_dashboard_needs_login(client):
    assert client.get("/dashboard").status_code == 302


def test_admin_login_and_add_words(client):
    client.get("/login")
    with client.session_transaction() as s:
        token = s["csrf"]
    r = client.post("/login", data={"username": "admin", "password": "Admin@12345", "csrf": token})
    assert r.status_code == 302
    with client.session_transaction() as s:
        token = s["csrf"]
    client.post("/dashboard/words", data={"words": "zebra99\nzebra99", "csrf": token})
    assert client.post("/api/check", json={"password": "zebra99"}).get_json()["is_common"]
    assert client.get("/dashboard").status_code == 200


def test_post_without_csrf_rejected(client):
    assert client.post("/login", data={"username": "a", "password": "b"}).status_code == 400


def test_leaked_list_check(client):
    import database
    database.init_db()
    with database.connect() as db:
        db.execute("INSERT OR IGNORE INTO leaked_password (sha1) VALUES (?)", (analyzer.sha1_hex("Zx9!leakedOne"),))
    d = client.post("/api/check", json={"password": "Zx9!leakedOne"}).get_json()
    assert d["leaked"] and d["score"] <= 10 and len(d["recommendations"]) == 3


def csrf_headers(client):
    client.get("/vault")
    with client.session_transaction() as s:
        return {"X-CSRF": s["csrf"]}


def test_vault_flow_stores_only_ciphertext(client):
    h = csrf_headers(client)
    assert client.post("/api/vault", json={"iv": "a", "data": "b"}, headers=h).status_code == 401
    salt, auth = "c2FsdHNhbHRzYWx0c2FsdA==", "A" * 44
    assert client.post("/api/account/register", json={"username": "Asha", "salt": salt, "auth": auth},
                       headers=h).status_code == 200
    assert client.post("/api/account/register", json={"username": "asha", "salt": salt, "auth": auth},
                       headers=h).status_code == 409
    assert client.post("/api/account/salt", json={"username": "asha"}, headers=h).get_json()["salt"] == salt
    assert client.post("/api/account/login", json={"username": "asha", "auth": "B" * 44}, headers=h).status_code == 401
    assert client.post("/api/account/login", json={"username": "asha", "auth": auth}, headers=h).status_code == 200
    item = client.post("/api/vault", json={"iv": "aXY=", "data": "Y2lwaGVydGV4dA=="}, headers=h).get_json()
    assert len(client.get("/api/vault").get_json()) == 1
    client.delete(f"/api/vault/{item['item_id']}", headers=h)
    assert client.get("/api/vault").get_json() == []


def test_vault_requires_csrf_header(client):
    client.get("/vault")
    assert client.post("/api/account/salt", json={"username": "x"}).status_code == 400


def test_unknown_user_gets_stable_fake_salt(client):
    h = csrf_headers(client)
    a = client.post("/api/account/salt", json={"username": "ghost"}, headers=h).get_json()["salt"]
    b = client.post("/api/account/salt", json={"username": "ghost"}, headers=h).get_json()["salt"]
    assert a == b


def test_pages_render(client):
    for url in ("/", "/vault", "/secret", "/login"):
        assert client.get(url).status_code == 200


# ---------- team page ----------
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64


def admin_client(client):
    client.get("/login")
    with client.session_transaction() as s:
        t = s["csrf"]
    client.post("/login", data={"username": "admin", "password": "Admin@12345", "csrf": t})
    with client.session_transaction() as s:
        return s["csrf"]


def test_team_page_shows_seeded_members(client):
    html = client.get("/team").get_data(as_text=True)
    assert "Anshuman Kumar" in html and "Project Guide" in html


def test_team_admin_requires_login(client):
    assert client.get("/dashboard/team").status_code == 302
    assert client.post("/dashboard/team/save", data={"name": "x"}).status_code == 400


def test_team_add_with_photo_and_links(client):
    import io
    t = admin_client(client)
    r = client.post("/dashboard/team/save", content_type="multipart/form-data", data={
        "csrf": t, "name": "Test Person", "role": "Tester", "github": "javascript:alert(1)",
        "linkedin": "https://linkedin.com/in/test", "photo": (io.BytesIO(PNG), "me.png")})
    assert r.status_code == 302
    html = client.get("/team").get_data(as_text=True)
    assert "Test Person" in html and "javascript:alert" not in html and "linkedin.com/in/test" in html
    assert "static/team/" in html


def test_team_rejects_non_image(client):
    import io
    t = admin_client(client)
    r = client.post("/dashboard/team/save", content_type="multipart/form-data", follow_redirects=True, data={
        "csrf": t, "name": "Bad Upload", "photo": (io.BytesIO(b"<svg onload=alert(1)>"), "x.svg")})
    assert "PNG, JPG or WEBP" in r.get_data(as_text=True)
    assert "Bad Upload" not in client.get("/team").get_data(as_text=True)


def test_new_pages_render(client):
    for url in ("/generator", "/team"):
        assert client.get(url).status_code == 200
