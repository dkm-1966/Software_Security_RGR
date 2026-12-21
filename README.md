# MedBook — ціль і аудит РГР (варіант 10)

Навчальний **вразливий** вебсервіс запису на прийом до лікаря (Python/Flask+SQLite)
та повний аудит захищеності за методикою практикуму з дисципліни «Безпека
програмного забезпечення». Профіль: ін'єкції та XSS.

> ⚠️ Застосунок навмисно вразливий. Запускати **лише ізольовано** (127.0.0.1,
> мережевий простір без маршруту назовні). Усі дані синтетичні.

## Структура
- `app/` — застосунок-ціль (виправлена версія; baseline — у тезі `v0-vulnerable`)
- `tools/` — `semgrep_rules.yml`, `gate.py`, `gitleaks.toml`, `cvss.py`,
  `triage.py`, `audit_target*.txt`
- `scripts/` — `run_isolated.sh` (ізоляція+PoC), `poc.py`, `audit.sh`
- `tests/` — регресійні тести безпеки (pytest)
- `reports/before|after/` — звіти інструментів «до/після», докази PoC
- `docs/` — `report.pdf` (звіт РГР), `report.tex`, `threat_model.md`, `dfd.mmd`,
  `defense.md`, `cvss` (калькулятор у tools)

## Теги
- `v0-vulnerable` — вразливий baseline (7/7 експлуатовних, gate заблоковано)
- `v1-fixed` — усунено всі 7 вразливостей (0/7, 11 тестів pass, gate пройдено)

## Відтворення (Linux / WSL)
```bash
python3 -m venv venv && . venv/bin/activate
pip install -r requirements-dev.txt
# 1) ізольоване розгортання + докази експлуатованості
bash scripts/run_isolated.sh
# 2) конвеєр аудиту «до» (на тезі v0-vulnerable) і «після»
bash scripts/audit.sh reports/before
python tools/triage.py reports/before
# 3) регресійні тести
python -m pytest tests/ -q
```

## Підсумок «до/після»
| | до (v0) | після (v1) |
|---|---|---|
| PoC експлуатовано | 7/7 | 0/7 |
| Регресійні тести | 9 fail | 11 pass |
| Bandit / Semgrep ERROR | 10 / 7 | 0 / 0 |
| SCA (CVE) / секрети | 96 / 1 | 0 / 0 |
| gate.py | заблоковано | пройдено |
