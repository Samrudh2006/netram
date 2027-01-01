#!/usr/bin/env python3
"""Every script in tools/ is run by a step or declared, and neither list can rot.

netram runs its guards as individually named steps in .github/workflows/checks.yml. That works
today and it is silent tomorrow: a seventh guard added to tools/ is orphaned unless somebody
remembers to add a step, and the failure looks exactly like coverage - the file exists, so the
directory reads as guarded. loghawk's register gate found the same fault in itself on 2027-01-01:
`tools/check_orphan.py is a guard outside scripts/ and in no register: nothing runs it`.

So this enumerates tools/*.py and asks the workflow about each one. A script named in a `run:` step
is covered. A script that is not must be declared in tools/tool_coverage.json with the reason it
does not run on its own and where it does run instead - a library imported by another script, or a
manual tool a person runs. A declaration that names a file which is gone fails as stale, because a
stale waiver is how a gap becomes permanent.

    python3 tools/tool_coverage.py
    python3 tools/tool_coverage.py --list    # what it found, without judging it

    0  every script is named by a step or declared
    1  one is neither, or a declaration is stale
    3  there is no workflow to read, or no script to examine - so nothing was decided
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")
REGISTER = os.path.join(TOOLS, "tool_coverage.json")


def scripts() -> list:
    return sorted(name for name in os.listdir(TOOLS)
                  if name.endswith(".py") and name != os.path.basename(__file__))


def named_in_workflows() -> set:
    if not os.path.isdir(WORKFLOWS):
        return set()
    found = set()
    for name in sorted(os.listdir(WORKFLOWS)):
        if not name.endswith((".yml", ".yaml")):
            continue
        with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as handle:
            text = handle.read()
        for match in re.finditer(r"tools/([A-Za-z0-9_]+\.py)", text):
            found.add(match.group(1))
    return found


def load_register() -> dict:
    try:
        with open(REGISTER, encoding="utf-8") as handle:
            return json.load(handle)
    except OSError:
        return {}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true", help="print what it found and stop")
    args = parser.parse_args(argv)

    every = scripts()
    named = named_in_workflows()
    if args.list:
        for name in every:
            print("%-28s %s" % (name, "run by a step" if name in named else "not in a step"))
        return 0
    if not every:
        print("CANNOT CHECK: tools/ holds no script, so nothing was examined", file=sys.stderr)
        return 3
    if not named:
        print("CANNOT CHECK: no workflow names a tools/ script, so nothing was compared - a sweep "
              "that examines nothing is not a pass", file=sys.stderr)
        return 3

    register = load_register()
    unrun = [name for name in every if name not in named]
    problems = []
    for name in unrun:
        entry = register.get(name)
        if not entry:
            problems.append("%s is in no workflow step and in no declaration: add a step, or declare "
                            "it in tools/tool_coverage.json with the reason it does not run on its "
                            "own and where it runs instead" % name)
            continue
        reason = str(entry.get("reason", "")).strip()
        route = str(entry.get("route", "")).strip()
        if not reason or not route:
            problems.append("%s is declared with no reason or no route, which is not a declaration" % name)
    for name in sorted(set(register) - set(every)):
        problems.append("%s is declared and no longer exists - a stale waiver hides the gap it was "
                        "written for" % name)

    print("tool coverage: %d script(s) in tools/, %d named by a workflow step, %d declared, "
          "%d unaccounted" % (len(every), len([n for n in every if n in named]),
                              len([n for n in unrun if n in register]), len(problems)))
    if problems:
        for problem in problems:
            print("TOOL COVERAGE: " + problem, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
