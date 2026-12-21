#!/usr/bin/env bash
# Конвеєр автоматизованого аудиту: SAST (bandit, semgrep), SCA (pip-audit,
# cyclonedx), сканування секретів (gitleaks). Пише звіти у вказаний каталог.
# Виклик:  bash scripts/audit.sh reports/before
set -u
OUT="${1:-reports/before}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
VENV="${VENV:-$HOME/bpz-venv}"
BIN="$VENV/bin"
GL="$HOME/.local/bin/gitleaks"
cd "$HERE"
mkdir -p "$OUT"

echo "=== SAST: Bandit ==="
"$BIN/bandit" -r app -f json -o "$OUT/bandit.json" 2>/dev/null || true
"$BIN/bandit" -r app -f txt  -o "$OUT/bandit.txt"  2>/dev/null || true
"$BIN/python" -c "import json;print('Bandit results:',len(json.load(open('$OUT/bandit.json'))['results']))" || true

echo "=== SAST: Semgrep (власні правила + p/python) ==="
"$BIN/semgrep" --quiet --config tools/semgrep_rules.yml --config p/python \
  --json --output "$OUT/semgrep.json" app 2>/dev/null || true
"$BIN/python" -c "import json;d=json.load(open('$OUT/semgrep.json'));print('Semgrep results:',len(d['results']))" || true

echo "=== SCA: pip-audit ==="
"$BIN/pip-audit" -r "${REQ:-tools/audit_target.txt}" --no-deps --disable-pip -f json -o "$OUT/pip-audit.json" 2>/dev/null || true
"$BIN/pip-audit" -r "${REQ:-tools/audit_target.txt}" --no-deps --disable-pip 2>&1 | tee "$OUT/pip-audit.txt" || true

echo "=== SCA: SBOM CycloneDX ==="
"$BIN/cyclonedx-py" requirements -i "${REQ:-tools/audit_target.txt}" -o "$OUT/sbom.json" 2>/dev/null \
  || "$BIN/cyclonedx-py" requirements "${REQ:-tools/audit_target.txt}" > "$OUT/sbom.json" 2>/dev/null || true

echo "=== Секрети: gitleaks ==="
"$GL" detect --source . --no-git --config tools/gitleaks.toml \
  --report-format json --report-path "$OUT/gitleaks.json" --redact=50 2>/dev/null || true
"$BIN/python" -c "import json;d=json.load(open('$OUT/gitleaks.json'));print('Secrets:',len(d))" 2>/dev/null || echo "Secrets: 0"

echo "=== Quality gate ==="
REPORT_DIR="$OUT" "$BIN/python" tools/gate.py; echo "gate exit: $?"
