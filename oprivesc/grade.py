from __future__ import annotations

from typing import Any, Dict, List, Sequence

from .colours import C, color
from .severity import CATEGORIES, SEVERITIES, _SEV_PENALTY

def _letter(score: float) -> str:
    if score >= 95: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 50: return "E"
    return "F"

def grade_color(g: str) -> str:
    return color(g, {
        "A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.CYAN,
        "C": C.YELLOW, "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD,
    }.get(g, C.WHITE))

def score_bar(score: float, width: int = 20) -> str:
    filled = int(max(0, min(100, score)) / 100 * width)
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def compute_grade(findings: List[Dict[str, str]],
                  sections: Sequence[str]) -> Dict[str, Any]:
    subscores: Dict[str, int] = {}
    for cat in sections:
        cat_f = [x for x in findings if x["category"] == cat]
        pen = sum(_SEV_PENALTY.get(x["severity"], 0) for x in cat_f
                  if x["severity"] not in ("pass", "info"))
        # info doesn't penalize; multiple findings stack with soft cap
        score = max(0, 100 - min(100, pen))
        subscores[cat] = score
    # weighted overall
    total_w = sum(CATEGORIES[c][1] for c in sections if c in CATEGORIES) or 1
    overall = sum(subscores.get(c, 0) * CATEGORIES[c][1] for c in sections if c in CATEGORIES) / total_w
    caps = []
    crit = sum(1 for x in findings if x["severity"] == "critical")
    highs = sum(1 for x in findings if x["severity"] == "high")
    letter = _letter(overall)
    if crit:
        if letter in ("A+", "A", "B", "C", "D"):
            letter = "E"
            caps.append(f"{crit} critical finding(s) cap the grade at E")
    elif highs >= 4:
        order = ["F", "E", "D", "C", "B", "A", "A+"]
        if order.index(letter) > order.index("D"):
            letter = "D"
            caps.append(f"{highs} high-severity findings cap the grade at D")
    counts = {s: sum(1 for x in findings if x["severity"] == s) for s in SEVERITIES}
    return {
        "score": int(round(overall)),
        "grade": letter,
        "subscores": subscores,
        "counts": counts,
        "caps": caps,
    }
