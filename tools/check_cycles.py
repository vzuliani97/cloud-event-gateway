"""Fail if the SAM-transformed template has a resource dependency cycle.

cfn-lint does not see cycles that only appear after the SAM transform (a
function environment that references a role whose policy references the API
that integrates the same function). CloudFormation reports them only at
change-set time, so this check runs in CI first.

  python tools/check_cycles.py infra/template.yaml
"""

from __future__ import annotations

import os
import re
import sys

from cfnlint.decode import decode
from samtranslator.translator.transform import transform


class _NoManagedPolicies:
    def load(self) -> dict:
        return {}


def references(node: object) -> set[str]:
    found: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "Ref" and isinstance(value, str):
                found.add(value)
            elif key == "Fn::GetAtt":
                found.add(value[0] if isinstance(value, list) else value.split(".")[0])
            elif key == "Fn::Sub":
                text = value if isinstance(value, str) else value[0]
                found |= set(re.findall(r"\$\{([^}.!]+)", text))
                if isinstance(value, list):
                    found |= references(value[1])
            else:
                found |= references(value)
    elif isinstance(node, list):
        for item in node:
            found |= references(item)
    return found


def main(path: str) -> int:
    os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
    with open(path, encoding="utf-8") as fh:
        text = re.sub(r"CodeUri: \S+", "CodeUri: s3://placeholder/code.zip", fh.read())
    tmp = path + ".cycles.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    try:
        template, _ = decode(tmp)
    finally:
        os.remove(tmp)
    resources = transform(template, {}, _NoManagedPolicies())["Resources"]

    def deps(body: dict) -> set[str]:
        explicit = body.get("DependsOn", [])
        return set(explicit if isinstance(explicit, list) else [explicit])

    graph = {n: {d for d in references(b) | deps(b) if d in resources} for n, b in resources.items()}
    state: dict[str, int] = {}

    def visit(node: str, path: list[str]) -> list[str] | None:
        state[node] = 1
        for nxt in graph[node]:
            if state.get(nxt) == 1:
                return [*path, node, nxt]
            if not state.get(nxt) and (cycle := visit(nxt, [*path, node])):
                return cycle
        state[node] = 2
        return None

    for name in resources:
        if not state.get(name) and (cycle := visit(name, [])):
            print("dependency cycle: " + " -> ".join(cycle))
            return 1
    print(f"no dependency cycles ({len(resources)} resources after transform)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
