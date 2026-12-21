"""Регресійні тести безпеки MedBook (РГР, варіант 10).

Кожен тест фіксує БЕЗПЕЧНУ очікувану поведінку: він НЕ проходить на вразливому
baseline (тег v0-vulnerable) і проходить після виправлення. Мережа не потрібна —
використовується тестовий клієнт Flask у процесі.
"""
import base64
import os
import pickle
import re

from conftest import login


# --- VULN-01: SQL-ін'єкція у формі входу (CWE-89) ---
def test_sqli_login_rejected(client):
    r = login(client, "admin' -- ", "будь-що")
    # після виправлення обхід неможливий: немає редіректу на /appointments
    assert "/appointments" not in r.headers.get("Location", "")
    assert r.status_code == 200


def test_valid_login_still_works(client):
    r = login(client, "olena", "qwerty123")
    assert r.status_code in (302, 303)
    assert "/appointments" in r.headers.get("Location", "")


# --- VULN-02a: SQL-ін'єкція у пошуку (CWE-89) ---
def test_sqli_search_no_leak(client):
    q = "zzz' UNION SELECT id, username, password, role FROM patients -- "
    r = client.get("/search", query_string={"q": q})
    body = r.get_data(as_text=True)
    assert not re.search(r"\b[0-9a-f]{32}\b", body)  # немає витоку MD5-хешів


# --- VULN-02b: відбите XSS (CWE-79) ---
def test_reflected_xss_escaped(client):
    r = client.get("/search", query_string={"q": "<script>alert(1)</script>"})
    body = r.get_data(as_text=True)
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body


# --- VULN-03: збережене XSS (CWE-79) ---
def test_stored_xss_escaped(client):
    login(client, "olena", "qwerty123")
    payload = "<script>document.title='x'</script>"
    client.post("/appointment/new",
                data={"doctor_id": "1", "slot": "2026-12-30 10:00", "reason": payload})
    # знайти свій запис
    lst = client.get("/appointments").get_data(as_text=True)
    ids = re.findall(r"/appointment/(\d+)", lst)
    assert ids
    view = client.get("/appointment/%s" % ids[-1]).get_data(as_text=True)
    assert payload not in view
    assert "&lt;script&gt;" in view


# --- VULN-06: IDOR (CWE-639) ---
def test_idor_blocked(client):
    login(client, "olena", "qwerty123")      # olena (id=2)
    r = client.get("/appointment/3")          # запис #3 належить ihor (id=3)
    assert r.status_code in (403, 404)


# --- VULN-04: ін'єкція команд ОС (CWE-78) ---
def test_command_injection_blocked(client):
    # вхід адміном валідними обліковими даними
    login(client, "admin", "Adm1n!pass")
    marker = "/tmp/medbook_test_cmdi"
    if os.path.exists(marker):
        os.remove(marker)
    client.get("/admin/export", query_string={"format": "csv; touch %s" % marker})
    assert not os.path.exists(marker)
    if os.path.exists(marker):
        os.remove(marker)


# --- VULN-05: небезпечна десеріалізація (CWE-502) ---
def test_insecure_deserialization_blocked(client):
    marker = "/tmp/medbook_test_deser"
    if os.path.exists(marker):
        os.remove(marker)

    class Exploit:
        def __reduce__(self):
            return (os.system, ("touch %s" % marker,))

    cookie = base64.b64encode(pickle.dumps(Exploit())).decode()
    client.set_cookie("prefs", cookie)
    client.get("/prefs")
    assert not os.path.exists(marker)
    if os.path.exists(marker):
        os.remove(marker)


# --- VULN-07: слабке хешування паролів (CWE-916) ---
def test_password_hash_not_md5(client):
    from app import db as dbmod
    conn = dbmod.get_conn()
    row = conn.execute("SELECT password FROM patients WHERE username='olena'").fetchone()
    conn.close()
    h = row["password"]
    assert not re.fullmatch(r"[0-9a-f]{32}", h)   # не «голий» MD5
    assert h.startswith("$argon2") or h.startswith("$2b$")  # сучасний KDF


# --- VULN-08: захардкоджені секрети (CWE-798) ---
def test_no_hardcoded_secret_in_source():
    base = os.path.join(os.path.dirname(__file__), "..", "app", "main.py")
    src = open(base, encoding="utf-8").read()
    assert "medbook-super-secret-key-2026" not in src
    assert "ghp_" not in src


# --- VULN-10: вимкнений debug (CWE-489) ---
def test_debug_disabled(client):
    assert client.application.debug is False
