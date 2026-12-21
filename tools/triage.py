"""Зведення знахідок усіх інструментів у єдину таблицю + тріаж.

Читає reports/<dir>/{bandit,semgrep,pip-audit,gitleaks}.json, нормалізує у
спільний формат і приєднує експертний вердикт тріажу (істинна/хибнопозитивна)
з обґрунтуванням. Пише reports/findings.csv і reports/triage.md.

Запуск:  python tools/triage.py reports/before
"""
import csv
import json
import os
import sys

# Вердикт тріажу, прив'язаний до (інструмент, правило, рядок).
# TP — істинна; FP — хибнопозитивна; INFO — інформаційна (не експлуатовна сама собою).
VERDICTS = {
    ("bandit", "B324", 22): ("TP", "VULN-07", "CWE-327/916",
        "MD5 без солі для паролів — реальна слабкість."),
    ("bandit", "B403", 10): ("INFO", "VULN-05", "CWE-502",
        "Імпорт pickle — лише вказівник; експлуатовним є pickle.loads нижче."),
    ("bandit", "B404", 12): ("INFO", "VULN-04", "CWE-78",
        "Імпорт subprocess — лише вказівник; небезпечним є виклик з shell=True."),
    ("bandit", "B105", 23): ("TP", "VULN-08", "CWE-798",
        "Захардкоджений SECRET_KEY — справжній секрет у коді."),
    ("bandit", "B105", 24): ("TP", "VULN-08", "CWE-798",
        "Захардкоджений API-токен — справжній секрет у коді."),
    ("bandit", "B608", 68): ("TP", "VULN-01", "CWE-89",
        "SQL-запит входу будується форматуванням рядка — підтверджено PoC."),
    ("bandit", "B608", 96): ("TP", "VULN-02a", "CWE-89",
        "SQL-запит пошуку будується форматуванням рядка — підтверджено PoC."),
    ("bandit", "B301", 181): ("TP", "VULN-05", "CWE-502",
        "pickle.loads з cookie — RCE, підтверджено PoC."),
    ("bandit", "B110", 182): ("FP", "", "",
        "try/except/pass — дефект якості коду, не вразливість; свідомий відкат."),
    ("bandit", "B201", 211): ("TP", "VULN-10", "CWE-489",
        "Flask debug=True у шляху запуску — інтерактивна консоль Werkzeug."),
    ("semgrep", "insecure-hash-algorithm-md5", 22): ("TP", "VULN-07", "CWE-327", "Дублює B324."),
    ("semgrep", "md5-used-as-password", 22): ("TP", "VULN-07", "CWE-916", "Дублює B324."),
    ("semgrep", "medbook-weak-hash", 22): ("TP", "VULN-07", "CWE-916", "Власне правило; дублює B324."),
    ("semgrep", "sql-injection-db-cursor-execute", 63): ("TP", "VULN-01", "CWE-89", "Вхід у текст запиту."),
    ("semgrep", "tainted-sql-string", 67): ("TP", "VULN-01", "CWE-89", "Taint від request.form у SQL."),
    ("semgrep", "sql-injection-db-cursor-execute", 92): ("TP", "VULN-02a", "CWE-89", "Вхід у текст запиту."),
    ("semgrep", "tainted-sql-string", 95): ("TP", "VULN-02a", "CWE-89", "Taint від request.args у SQL."),
    ("semgrep", "raw-html-format", 105): ("TP", "VULN-02b", "CWE-79",
        "render_template_string зі вставленим q — відбите XSS/SSTI, підтверджено PoC."),
    ("semgrep", "medbook-pickle-loads", 181): ("TP", "VULN-05", "CWE-502", "Власне правило; дублює B301."),
    ("semgrep", "medbook-subprocess-shell-true", 197): ("TP", "VULN-04", "CWE-78", "Власне правило."),
    ("semgrep", "subprocess-injection", 197): ("TP", "VULN-04", "CWE-78", "shell=True з вводом."),
    ("semgrep", "dangerous-subprocess-use", 197): ("TP", "VULN-04", "CWE-78", "Дублює."),
    ("semgrep", "subprocess-shell-true", 197): ("TP", "VULN-04", "CWE-78", "Дублює."),
    ("semgrep", "directly-returned-format-string", 198): ("TP", "VULN-04", "CWE-79",
        "Вивід команди повертається у HTML без екранування."),
    ("semgrep", "raw-html-format", 198): ("TP", "VULN-04", "CWE-79", "Неекранований вивід."),
    ("semgrep", "raw-html-format", 203): ("TP", "VULN-09", "CWE-94",
        "render_template_string з request.path у 404 — SSTI."),
    ("semgrep", "debug-enabled", 211): ("TP", "VULN-10", "CWE-489", "debug=True."),
    ("semgrep", "medbook-flask-debug-true", 211): ("TP", "VULN-10", "CWE-489", "Власне правило; дублює."),
}


def norm_bandit(rpt):
    out = []
    for r in rpt.get("results", []):
        rule = r["test_id"]
        line = r["line_number"]
        path = r["filename"].replace("\\", "/")
        if "/app/" in path:
            path = "app/" + path.split("/app/", 1)[1]
        out.append(["bandit", rule, r["issue_severity"], path, line,
                    r["issue_text"][:90]])
    return out


def norm_semgrep(rpt):
    out = []
    for r in rpt.get("results", []):
        rule = r["check_id"].split(".")[-1]
        out.append(["semgrep", rule, r["extra"]["severity"],
                    r["path"], r["start"]["line"],
                    r["extra"]["message"].strip().replace("\n", " ")[:90]])
    return out


def norm_pip_audit(rpt):
    deps = rpt.get("dependencies", rpt) if isinstance(rpt, dict) else rpt
    out = []
    for dep in deps:
        vs = dep.get("vulns", [])
        if vs:
            ids = ", ".join(v.get("id", "") for v in vs[:3])
            out.append(["pip-audit", dep["name"], "HIGH",
                        "tools/audit_target.txt", 0,
                        f"{dep['name']}=={dep['version']}: {len(vs)} CVE ({ids}…)"])
    return out


def norm_gitleaks(rpt):
    out = []
    for f in (rpt or []):
        out.append(["gitleaks", f.get("RuleID", ""), "HIGH",
                    f.get("File", ""), f.get("StartLine", 0),
                    "Секрет у коді: " + f.get("RuleID", "")])
    return out


def main():
    rdir = sys.argv[1] if len(sys.argv) > 1 else "reports/before"
    load = lambda n: json.load(open(os.path.join(rdir, n), encoding="utf-8"))
    rows = []
    try: rows += norm_bandit(load("bandit.json"))
    except Exception: pass
    try: rows += norm_semgrep(load("semgrep.json"))
    except Exception: pass
    try: rows += norm_pip_audit(load("pip-audit.json"))
    except Exception: pass
    try: rows += norm_gitleaks(load("gitleaks.json"))
    except Exception: pass

    enriched = []
    for tool, rule, sev, path, line, msg in rows:
        verdict, vid, cwe, why = VERDICTS.get((tool, rule, line),
            ("TP" if tool in ("pip-audit", "gitleaks") else "REVIEW",
             "VULN-08" if tool == "gitleaks" else "", "", "Автоматичний вердикт."))
        enriched.append({
            "tool": tool, "rule": rule, "severity": sev, "file": path,
            "line": line, "verdict": verdict, "vuln_id": vid, "cwe": cwe,
            "message": msg, "triage": why,
        })

    os.makedirs("reports", exist_ok=True)
    with open("reports/findings.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["tool", "rule", "severity", "file",
                           "line", "verdict", "vuln_id", "cwe", "message", "triage"])
        w.writeheader()
        for e in enriched:
            w.writerow(e)

    tp = sum(1 for e in enriched if e["verdict"] == "TP")
    fp = sum(1 for e in enriched if e["verdict"] == "FP")
    info = sum(1 for e in enriched if e["verdict"] == "INFO")
    rev = sum(1 for e in enriched if e["verdict"] == "REVIEW")

    with open("reports/triage.md", "w", encoding="utf-8") as f:
        f.write("# Зведена таблиця знахідок і тріаж (стан «до»)\n\n")
        f.write(f"Усього знахідок: **{len(enriched)}** — "
                f"істинних (TP): {tp}, інформаційних (INFO): {info}, "
                f"хибнопозитивних (FP): {fp}, на ревʼю: {rev}.\n\n")
        f.write("| # | Інструмент | Правило | Рівень | Файл:рядок | Вердикт | Vuln | CWE | Обґрунтування |\n")
        f.write("|---|---|---|---|---|---|---|---|---|\n")
        for i, e in enumerate(enriched, 1):
            f.write(f"| {i} | {e['tool']} | {e['rule']} | {e['severity']} | "
                    f"{e['file']}:{e['line']} | {e['verdict']} | {e['vuln_id']} | "
                    f"{e['cwe']} | {e['triage']} |\n")
    print(f"Знахідок: {len(enriched)} | TP {tp} INFO {info} FP {fp} REVIEW {rev}")
    print("Записано reports/findings.csv і reports/triage.md")


if __name__ == "__main__":
    main()
