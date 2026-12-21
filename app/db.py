"""Шар даних MedBook (SQLite). Навчальна ізольована ціль РГР, варіант 10.

Усі дані синтетичні. Застосунок навмисно вразливий і призначений
ВИКЛЮЧНО для запуску в локальному ізольованому середовищі (127.0.0.1,
мережевий простір без маршруту назовні). Не розгортати у відкритих мережах.
"""
import os
import sqlite3
import hashlib

DB_PATH = os.environ.get("MEDBOOK_DB", os.path.join(os.path.dirname(__file__), "medbook.db"))


def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# [VULN-07] CWE-916/CWE-327: пароль хешується MD5 без солі.
def weak_hash(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


SCHEMA = """
CREATE TABLE IF NOT EXISTS patients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'patient'
);
CREATE TABLE IF NOT EXISTS doctors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name TEXT NOT NULL,
    speciality TEXT NOT NULL,
    bio TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS appointments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL,
    doctor_id INTEGER NOT NULL,
    slot TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (patient_id) REFERENCES patients(id),
    FOREIGN KEY (doctor_id) REFERENCES doctors(id)
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL
);
"""


def init_db(seed: bool = True):
    conn = get_conn()
    conn.executescript(SCHEMA)
    cur = conn.execute("SELECT COUNT(*) AS n FROM patients")
    if seed and cur.fetchone()["n"] == 0:
        patients = [
            ("admin", weak_hash("Adm1n!pass"), "Адміністратор системи", "admin"),
            ("olena", weak_hash("qwerty123"), "Олена Петренко", "patient"),
            ("ihor", weak_hash("hunter2!!"), "Ігор Коваль", "patient"),
        ]
        conn.executemany(
            "INSERT INTO patients(username,password,full_name,role) VALUES(?,?,?,?)",
            patients,
        )
        doctors = [
            ("Марія Левчук", "Терапевт", "Сімейна медицина, 12 років практики"),
            ("Андрій Бондар", "Кардіолог", "Кардіологія, УЗД серця"),
            ("Наталія Савчук", "Дерматолог", "Дерматологія та косметологія"),
        ]
        conn.executemany(
            "INSERT INTO doctors(full_name,speciality,bio) VALUES(?,?,?)", doctors
        )
        # синтетичні записи на прийом
        appts = [
            (2, 1, "2026-12-22 09:00", "Планова консультація"),
            (2, 2, "2026-12-23 11:30", "Контроль тиску"),
            (3, 3, "2026-12-24 15:00", "Огляд"),
        ]
        conn.executemany(
            "INSERT INTO appointments(patient_id,doctor_id,slot,reason) VALUES(?,?,?,?)",
            appts,
        )
        conn.commit()
    conn.close()


if __name__ == "__main__":
    init_db()
    print("DB initialised at", DB_PATH)
