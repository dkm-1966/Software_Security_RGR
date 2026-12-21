"""Калькулятор базової оцінки CVSS v3.1 (вектор -> оцінка + рівень)."""
import math
import sys

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
AC = {"L": 0.77, "H": 0.44}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x):
    return math.ceil(x * 10) / 10.0


def base_score(vector: str) -> float:
    parts = dict(p.split(":") for p in vector.replace("CVSS:3.1/", "").split("/"))
    scope_changed = parts["S"] == "C"
    pr = (PR_C if scope_changed else PR_U)[parts["PR"]]
    iss = 1 - (1 - CIA[parts["C"]]) * (1 - CIA[parts["I"]]) * (1 - CIA[parts["A"]])
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    expl = 8.22 * AV[parts["AV"]] * AC[parts["AC"]] * pr * UI[parts["UI"]]
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + expl), 10))
    return _roundup(min(impact + expl, 10))


def level(score: float) -> str:
    if score == 0:
        return "немає"
    if score < 4.0:
        return "низький"
    if score < 7.0:
        return "середній"
    if score < 9.0:
        return "високий"
    return "критичний"


if __name__ == "__main__":
    for v in sys.argv[1:]:
        s = base_score(v)
        print(f"{v}\n  базова оцінка: {s} ({level(s)})")
