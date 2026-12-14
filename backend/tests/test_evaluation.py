import json

import pytest

from app.domain.interfaces.analyzer import Analyzer
from app.domain.interfaces.llm_client import LLMClient
from app.domain.interfaces.retriever import Retriever
from app.domain.models.finding import Evidence, Finding, Severity
from app.evaluation.__main__ import main
from app.evaluation.cases import CaseFileError, TestCase, load_cases
from app.evaluation.metrics import evaluate, run_case
from app.infrastructure.analyzers.composite_analyzer import incomplete_finding

TRANSACTION = {
    "request": {"method": "GET", "url": "http://lab.local/"},
    "response": {"status_code": 200},
}


def finding(weakness: str) -> Finding:
    return Finding(
        weakness=weakness,
        severity=Severity.LOW,
        confidence=0.5,
        evidence=[Evidence(location="response.body", description="x")],
        explanation="x",
        recommendation="x",
    )


class FixedAnalyzer(Analyzer):
    def __init__(self, by_url: dict[str, list[str]]):
        self.by_url = by_url

    def analyze(self, transaction):
        return [finding(w) for w in self.by_url.get(transaction.request.url, [])]


class BrokenAnalyzer(Analyzer):
    def analyze(self, transaction):
        raise RuntimeError("boom")


def case(case_id, label, expected, url="http://lab.local/", family="demo"):
    tx = {**TRANSACTION, "request": {**TRANSACTION["request"], "url": url}}
    return TestCase.model_validate(
        {
            "id": case_id,
            "family": family,
            "label": label,
            "transaction": tx,
            "expected": expected,
        }
    )


def test_counts_tp_fp_fn_tn_and_scores():
    cases = [
        case("V1", "vulnerable", ["A"], "http://lab.local/1"),  # TP
        case("V2", "vulnerable", ["A", "B"], "http://lab.local/2"),  # TP + FN
        case("B1", "benign", [], "http://lab.local/3"),  # FP
        case("B2", "benign", [], "http://lab.local/4"),  # TN
    ]
    analyzer = FixedAnalyzer(
        {
            "http://lab.local/1": ["A"],
            "http://lab.local/2": ["A"],
            "http://lab.local/3": ["C"],
        }
    )
    summary = evaluate(cases, {"demo": analyzer})["demo"]
    assert (summary.tp, summary.fp, summary.fn, summary.tn) == (2, 1, 1, 1)
    assert summary.precision == pytest.approx(2 / 3)
    assert summary.recall == pytest.approx(2 / 3)
    assert summary.f1 == pytest.approx(2 / 3)
    assert [r.passed for r in summary.results] == [True, False, False, True]


def test_analyzer_error_is_recorded_not_raised():
    result = run_case(case("V1", "vulnerable", ["A"]), BrokenAnalyzer())
    assert result.error == "RuntimeError"
    assert result.false_negatives == 1
    assert not result.passed


def test_timing_uses_clock():
    ticks = iter([1.0, 1.25])
    result = run_case(case("B1", "benign", []), FixedAnalyzer({}), lambda: next(ticks))
    assert result.duration_ms == pytest.approx(250.0)


def test_missing_analyzer_for_family_is_an_error():
    with pytest.raises(ValueError, match="No analyzer"):
        evaluate([case("B1", "benign", [])], {})


@pytest.mark.parametrize(
    ("label", "expected"), [("benign", ["A"]), ("vulnerable", []), ("maybe", [])]
)
def test_label_must_match_expected(label, expected):
    with pytest.raises(ValueError):
        case("X", label, expected)


def write_case(root, folder, data):
    path = root / folder / f"{data['id']}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def raw(case_id, family="demo"):
    return {
        "id": case_id,
        "family": family,
        "label": "benign",
        "transaction": TRANSACTION,
        "expected": [],
    }


def test_loader_sorts_and_filters(tmp_path):
    write_case(tmp_path, "zeta", raw("Z1", "zeta"))
    write_case(tmp_path, "demo", raw("D2"))
    write_case(tmp_path, "demo", raw("D1"))
    assert [c.id for c in load_cases(tmp_path)] == ["D1", "D2", "Z1"]
    assert [c.id for c in load_cases(tmp_path, ["zeta"])] == ["Z1"]


def test_loader_rejects_folder_mismatch(tmp_path):
    write_case(tmp_path, "other", raw("D1"))
    with pytest.raises(CaseFileError, match="must match folder"):
        load_cases(tmp_path)


def test_loader_rejects_duplicate_ids(tmp_path):
    write_case(tmp_path, "demo", raw("D1"))
    write_case(tmp_path, "zeta", {**raw("D1", "zeta")})
    (tmp_path / "zeta" / "D1.json").rename(tmp_path / "zeta" / "copy.json")
    with pytest.raises(CaseFileError, match="duplicate"):
        load_cases(tmp_path)


def test_loader_rejects_invalid_json(tmp_path):
    (tmp_path / "demo").mkdir()
    (tmp_path / "demo" / "bad.json").write_text("{", encoding="utf-8")
    with pytest.raises(CaseFileError):
        load_cases(tmp_path)


def test_cli_prints_table_and_writes_json(tmp_path, capsys):
    write_case(tmp_path, "sql_injection", raw("S1", "sql_injection"))
    out = tmp_path / "results.json"
    assert main(["--cases-dir", str(tmp_path), "--json", str(out), "-v"]) == 0
    assert "sql_injection" in capsys.readouterr().out
    payload = json.loads(out.read_text())
    assert payload["mode"] == "rule"
    assert payload["families"]["sql_injection"][0]["case_id"] == "S1"


def test_cli_without_cases_fails(tmp_path, capsys):
    assert main(["--cases-dir", str(tmp_path)]) == 1
    assert "No test cases" in capsys.readouterr().out


DISCLOSURE = "Database error message disclosure"


class FakeLlm(LLMClient):
    def generate(self, prompt: str) -> str:
        assert "Reference knowledge" in prompt
        return json.dumps(
            {
                "findings": [
                    {
                        "weakness": DISCLOSURE,
                        "cwe": "CWE-209",
                        "severity": "low",
                        "confidence": 0.6,
                        "evidence": [{"location": "response.body", "description": "x"}],
                        "explanation": "x",
                        "recommendation": "x",
                    }
                ]
            }
        )


class FakeRetriever(Retriever):
    def retrieve(self, query: str, top_k: int = 5) -> list[str]:
        return ["CWE-209: generation of error message containing sensitive info"]


def make_llm() -> LLMClient:
    return FakeLlm()


def make_retriever() -> Retriever:
    return FakeRetriever()


def make_wrong_type() -> object:
    return object()


def error_case(tmp_path):
    data = {
        **raw("S1", "sql_injection"),
        "label": "vulnerable",
        "expected": [DISCLOSURE],
        "transaction": {
            "request": {"method": "GET", "url": "http://lab.local/x"},
            "response": {"status_code": 500, "body": "SQLSTATE[HY000] general error"},
        },
    }
    write_case(tmp_path, "sql_injection", data)


@pytest.mark.parametrize(
    ("extra", "mode"),
    [
        (["--llm", f"{__name__}:make_llm"], "llm"),
        (
            [
                "--llm",
                f"{__name__}:make_llm",
                "--retriever",
                f"{__name__}:make_retriever",
            ],
            "rag",
        ),
    ],
)
def test_cli_llm_and_rag_modes(tmp_path, capsys, extra, mode):
    error_case(tmp_path)
    out = tmp_path / "r.json"
    args = ["--cases-dir", str(tmp_path), "--family", "sql_injection", "--json"]
    assert main([*args, str(out), *extra]) == 0
    payload = json.loads(out.read_text())
    assert payload["mode"] == mode
    assert payload["llm_calls"] == 1
    assert payload["families"]["sql_injection"][0]["predicted"] == [DISCLOSURE]
    assert f"mode: {mode}" in capsys.readouterr().out


@pytest.mark.parametrize(
    "extra",
    [
        ["--retriever", f"{__name__}:make_retriever"],
        ["--llm", "no_colon"],
        ["--llm", f"{__name__}:make_wrong_type"],
    ],
)
def test_cli_rejects_bad_factories(tmp_path, extra):
    error_case(tmp_path)
    with pytest.raises(SystemExit):
        main(["--cases-dir", str(tmp_path), "--family", "sql_injection", *extra])


def test_diagnostic_findings_are_not_false_positives():
    class Partial(Analyzer):
        def analyze(self, transaction) -> list[Finding]:
            return [incomplete_finding("X", RuntimeError())]

    case = load_cases(families=["mfa"])[0]
    result = run_case(case, Partial())
    assert result.predicted == []
    assert result.diagnostics == ["Analysis incomplete (X)"]
    assert not result.passed


def test_zero_true_positives_has_zero_f1_not_an_undefined_score():
    cases = [case("V1", "vulnerable", ["A"])]
    summary = evaluate(cases, {"demo": FixedAnalyzer({})})["demo"]
    assert summary.f1 == 0.0


def test_latency_percentiles_and_diagnostics_do_not_count_as_true_negatives():
    from app.evaluation.metrics import FamilySummary

    diagnostic = run_case(case("B1", "benign", []), FixedAnalyzer({}))
    diagnostic.diagnostics.append("Analysis incomplete (demo)")
    diagnostic.duration_ms = 50
    summary = FamilySummary("demo", [diagnostic])
    assert summary.tn == 0
    assert summary.report()["passed_cases"] == 0
    assert summary.median_ms == 50
    assert summary.p95_ms == 50


def lab_case(case_id="LAB1", family="sql_injection"):
    return {
        **raw(case_id, family),
        "dataset": "lab_capture",
        "reference": "https://portswigger.net/web-security/sql-injection/lab-login-bypass",
        "captured_at": "2026-11-11T20:00:00+07:00",
        "collected_by": "test collector",
        "description": "Normal login, no payload",
    }


@pytest.mark.parametrize(
    "missing", ["reference", "captured_at", "collected_by", "description"]
)
def test_lab_cases_require_provenance(missing):
    data = lab_case()
    data.pop(missing)
    with pytest.raises(ValueError, match="lab_capture"):
        TestCase.model_validate(data)


def test_dataset_filter_does_not_mix_regression_and_captures(tmp_path):
    write_case(tmp_path, "sql_injection", raw("REG1", "sql_injection"))
    write_case(tmp_path, "sql_injection", lab_case())
    assert [c.id for c in load_cases(tmp_path, dataset="lab_capture")] == ["LAB1"]
    assert [c.id for c in load_cases(tmp_path, dataset="regression")] == ["REG1"]


def test_comparison_uses_same_snapshot_and_reports_actual_family_modes(tmp_path):
    from app.evaluation.compare import main as compare

    root = tmp_path / "cases"
    write_case(root, "sql_injection", raw("SQL1", "sql_injection"))
    write_case(root, "mfa", raw("MFA1", "mfa"))
    out = tmp_path / "run"
    assert (
        compare(
            [
                "--cases-dir",
                str(root),
                "--modes",
                "rule",
                "llm",
                "rag",
                "--llm",
                f"{__name__}:make_llm",
                "--out-dir",
                str(out),
            ]
        )
        == 0
    )
    report = json.loads((out / "results.json").read_text())
    runs = report["runs"]
    assert len({run["dataset"]["sha256"] for run in runs}) == 1
    assert runs[-1]["family_modes"] == {"mfa": "rag", "sql_injection": "rag"}
    assert runs[0]["dataset"]["sources"] == {"regression": 2}
    assert (out / "summary.csv").read_text().count("sql_injection") == 3
    with pytest.raises(SystemExit):
        compare(["--out-dir", str(out)])


def test_comparison_without_lab_data_fails_without_creating_results(tmp_path):
    from app.evaluation.compare import main as compare

    out = tmp_path / "empty-run"
    empty_cases = tmp_path / "cases"
    empty_cases.mkdir()
    # Point at an empty tree: the repository now ships real lab captures, so the
    # "no lab data" condition has to be constructed instead of assumed.
    with pytest.raises(SystemExit):
        compare(
            [
                "--dataset",
                "lab_capture",
                "--cases-dir",
                str(empty_cases),
                "--out-dir",
                str(out),
            ]
        )
    assert not out.exists()


def test_dataset_hash_binds_both_labels_and_transactions():
    from app.evaluation.__main__ import dataset_metadata

    original = TestCase.model_validate(raw("REG1"))
    changed_label = original.model_copy(
        update={"label": "vulnerable", "expected": ["A"]}
    )
    changed_response = original.model_copy(deep=True)
    changed_response.transaction.response.body = "Changed capture"
    hashes = {
        dataset_metadata([c])["sha256"]
        for c in (original, changed_label, changed_response)
    }
    assert len(hashes) == 3
