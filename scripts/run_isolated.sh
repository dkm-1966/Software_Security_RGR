#!/usr/bin/env bash
# Ізольоване розгортання цілі + прогін доказів експлуатованості.
# Усе відбувається у новому мережевому просторі БЕЗ маршруту назовні
# (unshare -rn): доступний лише loopback, ціль слухає 127.0.0.1:8080.
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
VENV="${VENV:-$HOME/bpz-venv}"
PY="$VENV/bin/python"

cd "$HERE"
rm -f app/medbook.db
"$PY" -m app.db  # ініціалізувати й засіяти БД синтетичними даними

unshare -rn bash -s <<ISOLATED
set -u
ip link set lo up
echo "[netns] маршрути (має бути лише loopback):"
ip route show || true
echo "[netns] зовнішня мережа недоступна:"
curl -m 2 -sI http://1.1.1.1 >/dev/null 2>&1 && echo "  УВАГА: є вихід у мережу" || echo "  OK: виходу немає"

cd "$HERE"
MEDBOOK_DB="$HERE/app/medbook.db" "$PY" -c "from app import create_app; create_app().run(host='127.0.0.1', port=8080, debug=False, use_reloader=False)" >reports/server.log 2>&1 &
SRV=\$!
sleep 2
TARGET=http://127.0.0.1:8080 EVIDENCE_OUT="${EVIDENCE_OUT:-$HERE/reports/exploit_evidence.json}" "$PY" scripts/poc.py
RC=\$?
kill \$SRV 2>/dev/null
exit \$RC
ISOLATED
