#!/usr/bin/env python3
"""Render an evidence-based, standalone appliance task tracker from JSON."""
import argparse
import collections
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STATES = ("verified", "partial", "open", "blocked")
LABELS = {"verified": "Verified", "partial": "In progress", "open": "Not complete", "blocked": "Blocked"}
BEGIN = "<!-- BEGIN APPLIANCE DEVELOPMENT PROGRESS -->"
END = "<!-- END APPLIANCE DEVELOPMENT PROGRESS -->"


def validate(data):
    if data.get("schema") != 1 or len(data.get("phases", [])) != 11:
        raise ValueError("expected 11 appliance phases")
    ids = set()
    for i, phase in enumerate(data["phases"], 1):
        if phase["id"] != f"P{i:02d}" or not phase["tasks"]:
            raise ValueError("invalid phase")
        for task in phase["tasks"]:
            if (task["id"] in ids or not task["id"].startswith(phase["id"] + "-")
                    or task["state"] not in STATES or not all(task[k] for k in ("title", "next", "evidence"))):
                raise ValueError("invalid or duplicate task")
            if task["state"] == "verified" and not task["evidence"].startswith(
                    "https://github.com/agit8or1/pr0tect/actions/runs/"):
                raise ValueError("verified task must point to exact evidence")
            ids.add(task["id"])
    checks = data["imageChecks"]
    if not (0 <= checks["passed"] <= checks["total"] and checks["total"] > 0):
        raise ValueError("invalid image qualification counts")
    return data


def counts(tasks):
    return collections.Counter(t["state"] for t in tasks)


def bar(done, total):
    filled = done * 10 // total
    return "█" * filled + "░" * (10 - filled)


def overview(data):
    tasks = [t for phase in data["phases"] for t in phase["tasks"]]
    c = counts(tasks)
    closed = sum(all(t["state"] == "verified" for t in p["tasks"]) for p in data["phases"])
    total = len(tasks)
    return c, closed, total


def summary(data):
    c, closed, total = overview(data)
    checks = data["imageChecks"]
    return (
        "## Development status\n\n"
        f"**RC1: {closed}/{len(data['phases'])} phases closed** · "
        f"**{c['verified']}/{total} tracked task groups verified** "
        f"({c['verified'] * 100 // total}% by count, not effort)\n\n"
        f"`{bar(c['verified'], total)}`  "
        f"{c['partial']} in progress · {c['open']} open · {c['blocked']} blocked\n\n"
        f"Build {data['qualifiedBuild']} development image: "
        f"**{checks['passed']}/{checks['total']} exact-image checks passed**; "
        "this does not qualify RC1.\n\n"
        "[Full task list, progress and release blockers](os/DEVELOPMENT.md) · "
        "[Release gates](os/RC1.md) · [Latest ISO and checksum](os/downloads/README.md)\n"
    )


def render(data):
    c, closed, total = overview(data)
    checks = data["imageChecks"]
    hist = data["historicalGateway"]
    lines = [
        "# pr0tect OS development tracker", "",
        f"As of {data['asOf']} · standalone appliance · RC1 remains on hold.", "",
        f"**{c['verified']}/{total} task groups verified** · "
        f"{c['partial']} in progress · {c['open']} open · {c['blocked']} blocked", "",
        f"`{bar(c['verified'], total)}` {c['verified'] * 100 // total}% verified by group count.", "",
        f"**{closed}/{len(data['phases'])} RC1 phases closed.** "
        f"Build {data['qualifiedBuild']}: [{checks['passed']}/{checks['total']} exact-image qualification checks passed]({checks['evidence']}).", "",
        "Counts measure the checklist groups below, not engineering effort or the probability of production readiness. "
        "Verified means the narrowly named scope has exact-image evidence, not the entire phase or release. "
        "In progress means partial implementation/evidence; open means remaining engineering or testing; "
        "blocked requires a stated external prerequisite. No phase closes while any group is unverified.", "",
        f"The earlier gateway application had [{hist['verified']}/{hist['total']} historical acceptance criteria verified]({hist['evidence']}) "
        f"on {hist['asOf']}; that separate score must not be presented as OS readiness.", "",
        "## Phase progress", "",
        "| Phase | Verified | Progress | In progress | Open | Blocked |",
        "| --- | ---: | --- | ---: | ---: | ---: |",
    ]
    for phase in data["phases"]:
        pc = counts(phase["tasks"])
        n = len(phase["tasks"])
        lines.append(f"| {phase['id']} {phase['title']} | {pc['verified']}/{n} | `{bar(pc['verified'], n)}` | {pc['partial']} | {pc['open']} | {pc['blocked']} |")
    lines += ["", "## Current blockers", ""]
    for phase in data["phases"]:
        for t in phase["tasks"]:
            if t["state"] == "blocked":
                lines.append(f"- **{t['id']} {t['title']}:** {t['next']} [Evidence / scope]({t['evidence']})")
    lines += ["", "## Complete task list", ""]
    for phase in data["phases"]:
        lines += [f"### {phase['id']} — {phase['title']}", "",
                  "| Task | Status | Remaining work / maintenance | Evidence or scope |",
                  "| --- | --- | --- | --- |"]
        for t in phase["tasks"]:
            lines.append(f"| {t['id']} {t['title']} | {LABELS[t['state']]} | {t['next']} | [Link]({t['evidence']}) |")
        lines.append("")
    lines += ["## Maintenance", "",
              "Edit development-progress.json with evidence and a date, then run `python3 os/progress.py --write` from the repository root. "
              "CI checks that this page and the development README summary match. Keep the original RC1 scope and roadmap intact; "
              "this index groups those requirements and does not waive their acceptance gates. "
              "Update only exact verified claims. Optional integrations never block standalone installation or runtime.", "",
              "[Full RC1 scope](RC1-SCOPE.md) · [Roadmap](ROADMAP.md) · [Readiness](RC1.md) · [Latest ISO](downloads/README.md)", ""]
    return "\n".join(lines)


def update_readme(text, data):
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        raise ValueError("missing or duplicate README progress markers")
    before, remainder = text.split(BEGIN, 1)
    _, after = remainder.split(END, 1)
    return before + BEGIN + "\n\n" + summary(data) + "\n" + END + after


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()
    data = validate(json.loads((ROOT / "development-progress.json").read_text()))
    readme = ROOT.parent / "README.md"
    outputs = {ROOT / "DEVELOPMENT.md": render(data),
               readme: update_readme(readme.read_text(), data)}
    for path, expected in outputs.items():
        if args.write:
            path.write_text(expected)
        elif not path.is_file() or path.read_text() != expected:
            raise SystemExit(f"{path.name} out of date; run python3 os/progress.py --write")
    print("Verified development tracker and README summary")


if __name__ == "__main__":
    main()
