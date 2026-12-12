from pathlib import Path

from scan_core.core.capabilities.mappings import load_mappings
from scan_core.core.contracts import CodeUnit, Location
from scan_core.core.flow.intra import IntraFlowResult, analyze_unit
from scan_core.services.orchestrator import analyze_file

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "data" / "corpus" / "py"
MAPPINGS = load_mappings()


def _analyze(source: str) -> IntraFlowResult:
    unit = CodeUnit(
        id="unit",
        artifact_id="artifact",
        path="demo.py",
        lang="python",
        location=Location(file="demo.py", line=1, col=0),
    )
    return analyze_unit(unit, source, MAPPINGS)


def _rules(path: Path) -> set[str]:
    report = analyze_file(path)
    return {finding.rule_id for finding in report.findings}


def test_subscript_container_corpus_leaks():
    assert _rules(CORPUS / "leak_dict.py") == {"flow:NET_EXFIL"}


def test_attribute_corpus_leaks():
    assert _rules(CORPUS / "leak_attr.py") == {"flow:NET_EXFIL"}


def test_list_method_corpus_leaks():
    assert _rules(CORPUS / "leak_list.py") == {"flow:NET_EXFIL"}


def test_augassign_corpus_leaks():
    assert _rules(CORPUS / "leak_aug.py") == {"flow:NET_EXFIL"}


def test_safe_containers_have_no_findings():
    assert _rules(CORPUS / "safe_containers.py") == set()


def test_container_literal_keeps_taint():
    source = """\
import os
import requests

def f():
    values = [os.environ["X"]]
    requests.post("u", data=values[0])
"""

    assert _analyze(source).findings[0].rule_id == "flow:NET_EXFIL"


def test_kill_container_removes_label():
    source = """\
import os
import requests

def f():
    values = {"k": os.environ["X"]}
    values = {"k": "safe"}
    requests.post("u", data=values["k"])
"""

    assert _analyze(source).findings == []


def test_kill_attribute_removes_label():
    source = """\
import os
import requests

def f():
    box = object()
    box.token = os.environ["X"]
    box.token = "safe"
    requests.post("u", data=box.token)
"""

    assert _analyze(source).findings == []
