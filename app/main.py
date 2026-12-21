"""MedBook — вебсервіс запису на прийом до лікаря.

Виправлена версія (РГР, варіант 10). Кожне виправлення позначено [FIX VULN-NN]
з ідентифікатором CWE та відповідає регресійному тесту в tests/test_security.py.
"""
import os
import json
import base64
import secrets
import datetime

from flask import (
    Flask, request, redirect, url_for, make_response,
    render_template, session, abort,
)
from markupsafe import escape

from . import db


def _load_secret_key() -> str:
    # [FIX VULN-08] CWE-798: ключ береться з оточення, у коді секретів немає.
    key = os.environ.get("MEDBOOK_SECRET_KEY")
    if not key:
        # ефемерний ключ для локального запуску (у проді задається через env)
        key = secrets.token_hex(32)
    return key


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
        (datetime.datetime.now(datetime.timezone.utc).isoformat(), actor, action),
    )
    conn.commit()
    conn.close()


def create_app():
    app = Flask(__name__)
    app.secret_key = _load_secret_key()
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
            # [FIX VULN-01] CWE-89: параметризований запит + перевірка Argon2.
            row = conn.execute(
                "SELECT * FROM patients WHERE username = ?", (username,)
            ).fetchone()
            conn.close()
            if row and db.verify_password(row["password"], password):
                session["uid"] = row["id"]
                log_action(username, "login-success")
                return redirect(url_for("appointments"))
            error = "Невірний логін або пароль"  # узагальнене повідомлення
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
        # [FIX VULN-02a] CWE-89: параметризований LIKE з екрануванням шаблону.
        like = "%" + q.replace("%", r"\%").replace("_", r"\_") + "%"
        doctors = conn.execute(
            "SELECT * FROM doctors WHERE full_name LIKE ? ESCAPE '\\' "
            "OR speciality LIKE ? ESCAPE '\\'",
            (like, like),
        ).fetchall()
        conn.close()
        # [FIX VULN-02b] CWE-79: сталий шаблон, q передається як контекст
        # і автоматично екранується Jinja2 (без render_template_string).
        return render_template("search.html", q=q, doctors=doctors, user=current_user())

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
        row = conn.execute(
            "SELECT a.*, d.full_name AS doctor FROM appointments a "
            "JOIN doctors d ON d.id=a.doctor_id WHERE a.id=?",
            (aid,),
        ).fetchone()
        conn.close()
        if not row:
            abort(404)
        # [FIX VULN-06] CWE-639: доступ лише власнику запису або адміну.
        if row["patient_id"] != user["id"] and user["role"] != "admin":
            abort(403)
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
            # [FIX VULN-03] CWE-79: причина зберігається як є, але рендериться
            # з екрануванням (шаблон більше не використовує |safe).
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
        # [FIX VULN-05] CWE-502: налаштування читаються як JSON, а не pickle.
        raw = request.cookies.get("prefs")
        prefs = {"theme": "light", "lang": "uk"}
        if raw:
            try:
                data = json.loads(base64.b64decode(raw).decode("utf-8"))
                if isinstance(data, dict):
                    prefs["theme"] = str(data.get("theme", prefs["theme"]))[:32]
                    prefs["lang"] = str(data.get("lang", prefs["lang"]))[:8]
            except (ValueError, TypeError):
                pass
        return make_response(
            render_template("prefs.html", prefs=prefs, user=current_user())
        )

    ALLOWED_FORMATS = {"csv", "json"}

    @app.route("/admin/export")
    def admin_export():
        user = current_user()
        if not user or user["role"] != "admin":
            abort(403)
        fmt = request.args.get("format", "csv")
        # [FIX VULN-04] CWE-78: білий список замість shell; команди ОС не викликаються.
        if fmt not in ALLOWED_FORMATS:
            abort(400)
        return render_template("export.html", fmt=fmt, user=user)

    @app.errorhandler(404)
    def not_found(e):
        # [FIX VULN-09] CWE-94: сталий шаблон, шлях екранується як контекст.
        return render_template("404.html", path=escape(request.path)), 404

    @app.errorhandler(403)
    def forbidden(e):
        return render_template("404.html", path="доступ заборонено"), 403

    return app


if __name__ == "__main__":
    # [FIX VULN-10] CWE-489: debug вимкнено за замовчуванням (вмикається лише
    # явно через MEDBOOK_DEBUG=1 у локальному середовищі).
    debug = os.environ.get("MEDBOOK_DEBUG") == "1"
    create_app().run(host="127.0.0.1", port=8080, debug=debug)
