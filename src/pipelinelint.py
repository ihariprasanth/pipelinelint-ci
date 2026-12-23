"""GitHub Actions workflow security linter and CycloneDX 1.5 SBOM generator."""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import List


@dataclass(frozen=True)
class LintIssue:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str


USES_RE = re.compile(r"uses:\s*([A-Za-z0-9_.\-/]+)@([^\s#]+)")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
EXPR_IN_RUN_RE = re.compile(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment|head_commit)\.")
REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*(?:==|>=|~=)\s*([^\s;#]+)")


def lint_workflow(path: Path) -> List[LintIssue]:
    issues: List[LintIssue] = []
    text = path.read_text(encoding="utf-8", errors="ignore")
    has_permissions = bool(re.search(r"(?m)^permissions\s*:", text))
    if not has_permissions:
        issues.append(LintIssue("PL001", "medium", path.name, 1, "Workflow omits explicit top-level permissions block"))

    for idx, line in enumerate(text.splitlines(), start=1):
        m = USES_RE.search(line)
        if m:
            action, ref = m.group(1), m.group(2)
            if not SHA_RE.match(ref):
                issues.append(
                    LintIssue("PL002", "low", path.name, idx, f"Action '{action}@{ref}' is not pinned to a 40-char commit SHA")
                )
        if "permissions: write-all" in line:
            issues.append(LintIssue("PL003", "high", path.name, idx, "Avoid permissions: write-all"))
        if EXPR_IN_RUN_RE.search(line):
            issues.append(
                LintIssue("PL004", "high", path.name, idx, "Untrusted github.event expression interpolated in shell step (script injection risk)")
            )
        if "pull_request_target" in line:
            issues.append(
                LintIssue("PL005", "medium", path.name, idx, "pull_request_target runs with write/secret context — review carefully")
            )
    return issues


def generate_cyclonedx_sbom(req_path: Path, project_name: str = "project") -> dict:
    components = []
    for raw in req_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = REQ_LINE_RE.match(line)
        if not m:
            continue
        name, ver = m.group(1), m.group(2)
        components.append(
            {
                "type": "library",
                "name": name,
                "version": ver,
                "purl": f"pkg:pypi/{name.lower()}@{ver}",
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {"type": "application", "name": project_name},
        },
        "components": components,
    }


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Lint GitHub Actions workflows and generate CycloneDX SBOM.")
    parser.add_argument("--workflow", type=Path)
    parser.add_argument("--requirements", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    out_obj: dict = {}
    if args.workflow:
        out_obj["issues"] = [asdict(i) for i in lint_workflow(args.workflow)]
    if args.requirements:
        out_obj["sbom"] = generate_cyclonedx_sbom(args.requirements)
    rendered = json.dumps(out_obj, indent=2)
    if args.out:
        args.out.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
