"""Tests for GitHub Actions linter and CycloneDX SBOM generator."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pipelinelint import generate_cyclonedx_sbom, lint_workflow


class TestPipelineLint(unittest.TestCase):
    def test_detects_injection_write_all_and_unpinned_action(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wf = Path(tmp) / "bad.yml"
            wf.write_text(
                "on: pull_request_target\n"
                "permissions: write-all\n"
                "jobs:\n"
                "  build:\n"
                "    steps:\n"
                "      - uses: actions/checkout@v4\n"
                "      - run: echo ${{ github.event.issue.title }}\n",
                encoding="utf-8",
            )
            ids = {i.rule_id for i in lint_workflow(wf)}
            self.assertEqual(ids, {"PL002", "PL003", "PL004", "PL005"})

    def test_generates_cyclonedx_1_5(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("# comment\nfastapi==0.115.6\nnumpy>=1.26\n", encoding="utf-8")
            sbom = generate_cyclonedx_sbom(req, "demo-api")
            self.assertEqual(sbom["bomFormat"], "CycloneDX")
            self.assertEqual(sbom["specVersion"], "1.5")
            self.assertEqual(len(sbom["components"]), 2)
            self.assertEqual(sbom["components"][0]["purl"], "pkg:pypi/fastapi@0.115.6")


if __name__ == "__main__":
    unittest.main()
