"""MedBook — вебсервіс запису на прийом до лікаря.

НАВЧАЛЬНА ВРАЗЛИВА ЦІЛЬ (РГР, варіант 10: ін'єкції та XSS).
Запускати лише в ізольованому середовищі (127.0.0.1, без маршруту назовні).

Кожна навмисна вразливість позначена коментарем [VULN-NN] з ідентифікатором CWE,
щоб її було видно у звіті та в діффі виправлення.
"""
import os
import pickle
import base64
import subprocess
import datetime

from flask import (
    Flask, request, redirect, url_for, make_response,
    render_template, render_template_string, session, abort,
)

from . import db

# [VULN-08] CWE-798: секрети зашиті у код (їх виявляє сканер секретів gitleaks).
SECRET_KEY = "medbook-super-secret-key-2026"  # ТЕСТОВИЙ КЛЮЧ — не використовувати поза стендом
BACKUP_API_TOKEN = "ghp_examplea1b2c3d4e5f6g7h8i9j0K1L2M3N4O5P6"  # ТЕСТОВИЙ КЛЮЧ


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    conn = db.get_conn()
    row = conn.execute("SELECT * FROM patients WHERE id=?", (uid,)).fetchone()
    conn.close()
    return row


def log_action(actor: str, action: str):
    conn = db.get_conn()
    conn.execute(
        "INSERT INTO audit_log(ts,actor,action) VALUES(?,?,?)",
        (datetime.datetime.utcnow().isoformat(), actor, action),
    )
    conn.commit()
    conn.close()


def create_app():
    app = Flask(__name__)
    app.secret_key = SECRET_KEY
    db.init_db()

    @app.route("/")
    def index():
        conn = db.get_conn()
        doctors = conn.execute("SELECT * FROM doctors").fetchall()
        conn.close()
        return render_template("index.html", doctors=doctors, user=current_user())

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            conn = db.get_conn()
            # [VULN-01] CWE-89: SQL-ін'єкція — конкатенація вводу в текст запиту.
            query = (
                "SELECT * FROM patients WHERE username = '%s' AND password = '%s'"
                % (username, db.weak_hash(password))
            )
            try:
                row = conn.execute(query).fetchone()
            except Exception as exc:  # помилка БД віддається користувачу (інфо-витік)
                conn.close()
                return render_template("login.html", error="DB error: %s" % exc)
            conn.close()
            if row:
                session["uid"] = row["id"]
                log_action(username, "login-success")
                return redirect(url_for("appointments"))
            error = "Невірний логін або пароль"
            log_action(username, "login-failed")
        return render_template("login.html", error=error)

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.route("/search")
    def search():
        q = request.args.get("q", "")
        conn = db.get_conn()
        # [VULN-02a] CWE-89: SQL-ін'єкція у пошуку лікарів.
        sql = (
            "SELECT * FROM doctors WHERE full_name LIKE '%%%s%%' "
            "OR speciality LIKE '%%%s%%'" % (q, q)
        )
        try:
            doctors = conn.execute(sql).fetchall()
        except Exception as exc:
            doctors = []
        conn.close()
        # [VULN-02b] CWE-79: відбите XSS — ввід вставляється у HTML без екранування.
        page = """
        {%% extends "layout.html" %%}
        {%% block body %%}
        <h2>Результати пошуку</h2>
        <p>Ви шукали: %s</p>
        <ul>
        {%% for d in doctors %%}
          <li>{{ d['full_name'] }} — {{ d['speciality'] }}</li>
        {%% endfor %%}
        </ul>
        {%% endblock %%}
        """ % q
        return render_template_string(page, doctors=doctors, user=current_user())

    @app.route("/appointments")
    def appointments():
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        conn = db.get_conn()
        rows = conn.execute(
            "SELECT a.*, d.full_name AS doctor FROM appointments a "
            "JOIN doctors d ON d.id=a.doctor_id WHERE a.patient_id=?",
            (user["id"],),
        ).fetchall()
        conn.close()
        return render_template("appointments.html", appts=rows, user=user)

    @app.route("/appointment/<int:aid>")
    def appointment_view(aid):
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        conn = db.get_conn()
        # [VULN-06] CWE-639: IDOR — немає перевірки, що запис належить користувачу.
        row = conn.execute(
            "SELECT a.*, d.full_name AS doctor FROM appointments a "
            "JOIN doctors d ON d.id=a.doctor_id WHERE a.id=?",
            (aid,),
        ).fetchone()
        conn.close()
        if not row:
            abort(404)
        return render_template("appointment.html", a=row, user=user)

    @app.route("/appointment/new", methods=["GET", "POST"])
    def appointment_new():
        user = current_user()
        if not user:
            return redirect(url_for("login"))
        conn = db.get_conn()
        if request.method == "POST":
            doctor_id = request.form.get("doctor_id", "1")
            slot = request.form.get("slot", "")
            reason = request.form.get("reason", "")
            # [VULN-03] CWE-79: збережене XSS — причина зберігається «як є»
            # і далі рендериться без екранування у шаблоні appointment.html.
            conn.execute(
                "INSERT INTO appointments(patient_id,doctor_id,slot,reason) "
                "VALUES(?,?,?,?)",
                (user["id"], doctor_id, slot, reason),
            )
            conn.commit()
            conn.close()
            return redirect(url_for("appointments"))
        doctors = conn.execute("SELECT * FROM doctors").fetchall()
        conn.close()
        return render_template("appointment_new.html", doctors=doctors, user=user)

    @app.route("/prefs")
    def prefs():
        # [VULN-05] CWE-502: небезпечна десеріалізація pickle з cookie.
        raw = request.cookies.get("prefs")
        prefs = {"theme": "light", "lang": "uk"}
        if raw:
            try:
                prefs = pickle.loads(base64.b64decode(raw))
            except Exception:
                pass
        resp = make_response(
            render_template("prefs.html", prefs=prefs, user=current_user())
        )
        return resp

    @app.route("/admin/export")
    def admin_export():
        user = current_user()
        if not user or user["role"] != "admin":
            abort(403)
        fmt = request.args.get("format", "csv")
        # [VULN-04] CWE-78: ін'єкція команд ОС — ввід потрапляє у shell.
        cmd = "echo export complete: %s" % fmt
        out = subprocess.check_output(cmd, shell=True)  # nosec intentional
        return "<pre>%s</pre>" % out.decode("utf-8", "replace")

    @app.errorhandler(404)
    def not_found(e):
        # [VULN-09] CWE-94: SSTI — URL вставляється у шаблон, що виконується.
        tpl = "<h1>404</h1><p>Сторінку %s не знайдено</p>" % request.path
        return render_template_string(tpl), 404

    return app


if __name__ == "__main__":
    # [VULN-10] CWE-489: debug=True у боєздатному запуску (інтерактивна консоль).
    create_app().run(host="127.0.0.1", port=8080, debug=True)
