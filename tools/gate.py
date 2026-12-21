"""Критерій проходження (quality gate) конвеєра аудиту MedBook.

Варіант 10 (профіль «ін'єкції та XSS») використовує комбінований критерій:
складання блокується, якщо виконано хоча б одну умову:
  * є знахідки Bandit рівня HIGH понад поріг MAX_HIGH (типово 0);
  * Semgrep має знахідки рівня ERROR;
  * pip-audit виявив залежність із CVSS >= 7.0;
  * gitleaks знайшов секрет.
Повертає ненульовий код → CI сприймає як провал стадії.
"""
import json
import os
import sys


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return None


def bandit_high(report):
    if not report:
        return 0
    return sum(1 for r in report.get("results", [])
               if r.get("issue_severity") == "HIGH")


def semgrep_errors(report):
    if not report:
        return 0
    return sum(1 for r in report.get("results", [])
               if r.get("extra", {}).get("severity") == "ERROR")


def pip_audit_vuln_count(report):
    """Кількість залежностей із відомими вразливостями за звітом pip-audit."""
    if not report:
        return 0, 0
    deps = report.get("dependencies", report) if isinstance(report, dict) else report
    vuln_deps = 0
    total = 0
    for dep in deps:
        vs = dep.get("vulns", [])
        if vs:
            vuln_deps += 1
            total += len(vs)
    return vuln_deps, total


def gitleaks_count(report):
    if not report:
        return 0
    return len(report) if isinstance(report, list) else 0


def main():
    base = os.path.dirname(os.path.abspath(__file__))
    rpt = os.environ.get("REPORT_DIR", base)
    def p(name):
        return os.path.join(rpt, name)

    blocked = False
    bandit = load(p("bandit.json"))
    high = bandit_high(bandit)
    print("Bandit HIGH:", high)
    if high > int(os.environ.get("MAX_HIGH", "0")):
        print("::error::Quality gate: знахідки Bandit рівня HIGH")
        blocked = True

    semgrep = load(p("semgrep.json"))
    errs = semgrep_errors(semgrep)
    print("Semgrep ERROR:", errs)
    if errs > 0:
        print("::error::Quality gate: знахідки Semgrep рівня ERROR")
        blocked = True

    audit = load(p("pip-audit.json"))
    vuln_deps, total_vulns = pip_audit_vuln_count(audit)
    print(f"SCA (pip-audit): вразливих залежностей {vuln_deps}, записів {total_vulns}")
    if vuln_deps > 0:
        print("::error::Quality gate: вразливі сторонні залежності (SCA)")
        blocked = True

    gl = load(p("gitleaks.json"))
    secrets = gitleaks_count(gl)
    print("Секрети (gitleaks):", secrets)
    if secrets > 0:
        print("::error::Quality gate: виявлено секрет у коді")
        blocked = True

    if blocked:
        print("Quality gate: ЗАБЛОКОВАНО")
        return 1
    print("Quality gate: пройдено")
    return 0


if __name__ == "__main__":
    sys.exit(main())
