# Зведена таблиця знахідок і тріаж (стан «до»)

Усього знахідок: **39** — істинних (TP): 36, інформаційних (INFO): 2, хибнопозитивних (FP): 1, на ревʼю: 0.

| # | Інструмент | Правило | Рівень | Файл:рядок | Вердикт | Vuln | CWE | Обґрунтування |
|---|---|---|---|---|---|---|---|---|
| 1 | bandit | B324 | HIGH | app/db.py:22 | TP | VULN-07 | CWE-327/916 | MD5 без солі для паролів — реальна слабкість. |
| 2 | bandit | B403 | LOW | app/main.py:10 | INFO | VULN-05 | CWE-502 | Імпорт pickle — лише вказівник; експлуатовним є pickle.loads нижче. |
| 3 | bandit | B404 | LOW | app/main.py:12 | INFO | VULN-04 | CWE-78 | Імпорт subprocess — лише вказівник; небезпечним є виклик з shell=True. |
| 4 | bandit | B105 | LOW | app/main.py:23 | TP | VULN-08 | CWE-798 | Захардкоджений SECRET_KEY — справжній секрет у коді. |
| 5 | bandit | B105 | LOW | app/main.py:24 | TP | VULN-08 | CWE-798 | Захардкоджений API-токен — справжній секрет у коді. |
| 6 | bandit | B608 | MEDIUM | app/main.py:68 | TP | VULN-01 | CWE-89 | SQL-запит входу будується форматуванням рядка — підтверджено PoC. |
| 7 | bandit | B608 | MEDIUM | app/main.py:96 | TP | VULN-02a | CWE-89 | SQL-запит пошуку будується форматуванням рядка — підтверджено PoC. |
| 8 | bandit | B301 | MEDIUM | app/main.py:181 | TP | VULN-05 | CWE-502 | pickle.loads з cookie — RCE, підтверджено PoC. |
| 9 | bandit | B110 | LOW | app/main.py:182 | FP |  |  | try/except/pass — дефект якості коду, не вразливість; свідомий відкат. |
| 10 | bandit | B201 | HIGH | app/main.py:211 | TP | VULN-10 | CWE-489 | Flask debug=True у шляху запуску — інтерактивна консоль Werkzeug. |
| 11 | semgrep | insecure-hash-algorithm-md5 | WARNING | app/db.py:22 | TP | VULN-07 | CWE-327 | Дублює B324. |
| 12 | semgrep | medbook-weak-hash | WARNING | app/db.py:22 | TP | VULN-07 | CWE-916 | Власне правило; дублює B324. |
| 13 | semgrep | md5-used-as-password | WARNING | app/db.py:22 | TP | VULN-07 | CWE-916 | Дублює B324. |
| 14 | semgrep | sql-injection-db-cursor-execute | WARNING | app/main.py:63 | TP | VULN-01 | CWE-89 | Вхід у текст запиту. |
| 15 | semgrep | tainted-sql-string | ERROR | app/main.py:67 | TP | VULN-01 | CWE-89 | Taint від request.form у SQL. |
| 16 | semgrep | sql-injection-db-cursor-execute | WARNING | app/main.py:92 | TP | VULN-02a | CWE-89 | Вхід у текст запиту. |
| 17 | semgrep | tainted-sql-string | ERROR | app/main.py:95 | TP | VULN-02a | CWE-89 | Taint від request.args у SQL. |
| 18 | semgrep | raw-html-format | WARNING | app/main.py:105 | TP | VULN-02b | CWE-79 | render_template_string зі вставленим q — відбите XSS/SSTI, підтверджено PoC. |
| 19 | semgrep | raw-html-format | WARNING | app/main.py:105 | TP | VULN-02b | CWE-79 | render_template_string зі вставленим q — відбите XSS/SSTI, підтверджено PoC. |
| 20 | semgrep | medbook-pickle-loads | ERROR | app/main.py:181 | TP | VULN-05 | CWE-502 | Власне правило; дублює B301. |
| 21 | semgrep | subprocess-injection | ERROR | app/main.py:197 | TP | VULN-04 | CWE-78 | shell=True з вводом. |
| 22 | semgrep | medbook-subprocess-shell-true | ERROR | app/main.py:197 | TP | VULN-04 | CWE-78 | Власне правило. |
| 23 | semgrep | dangerous-subprocess-use | ERROR | app/main.py:197 | TP | VULN-04 | CWE-78 | Дублює. |
| 24 | semgrep | subprocess-shell-true | ERROR | app/main.py:197 | TP | VULN-04 | CWE-78 | Дублює. |
| 25 | semgrep | directly-returned-format-string | WARNING | app/main.py:198 | TP | VULN-04 | CWE-79 | Вивід команди повертається у HTML без екранування. |
| 26 | semgrep | raw-html-format | WARNING | app/main.py:198 | TP | VULN-04 | CWE-79 | Неекранований вивід. |
| 27 | semgrep | raw-html-format | WARNING | app/main.py:198 | TP | VULN-04 | CWE-79 | Неекранований вивід. |
| 28 | semgrep | raw-html-format | WARNING | app/main.py:203 | TP | VULN-09 | CWE-94 | render_template_string з request.path у 404 — SSTI. |
| 29 | semgrep | raw-html-format | WARNING | app/main.py:203 | TP | VULN-09 | CWE-94 | render_template_string з request.path у 404 — SSTI. |
| 30 | semgrep | debug-enabled | WARNING | app/main.py:211 | TP | VULN-10 | CWE-489 | debug=True. |
| 31 | semgrep | medbook-flask-debug-true | WARNING | app/main.py:211 | TP | VULN-10 | CWE-489 | Власне правило; дублює. |
| 32 | pip-audit | flask | HIGH | tools/audit_target.txt:0 | TP |  |  | Автоматичний вердикт. |
| 33 | pip-audit | werkzeug | HIGH | tools/audit_target.txt:0 | TP |  |  | Автоматичний вердикт. |
| 34 | pip-audit | jinja2 | HIGH | tools/audit_target.txt:0 | TP |  |  | Автоматичний вердикт. |
| 35 | pip-audit | pyyaml | HIGH | tools/audit_target.txt:0 | TP |  |  | Автоматичний вердикт. |
| 36 | pip-audit | requests | HIGH | tools/audit_target.txt:0 | TP |  |  | Автоматичний вердикт. |
| 37 | pip-audit | urllib3 | HIGH | tools/audit_target.txt:0 | TP |  |  | Автоматичний вердикт. |
| 38 | pip-audit | cryptography | HIGH | tools/audit_target.txt:0 | TP |  |  | Автоматичний вердикт. |
| 39 | gitleaks | github-pat | HIGH | app/main.py:24 | TP | VULN-08 |  | Автоматичний вердикт. |
