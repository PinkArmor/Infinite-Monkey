from app.domain.models.http_transaction import HttpTransaction
from app.infrastructure.analyzers.llm_analyzer import LLMAnalyzer
from app.services.dom_script_evidence import collect_dom_scripts

SEARCH_JS = """
function search(path) {
    var xhr = new XMLHttpRequest();
    xhr.onreadystatechange = function() {
        if (this.readyState == 4 && this.status == 200) {
            eval('var searchResultsObj = ' + this.responseText);
            displaySearchResults(searchResultsObj);
        }
    };
    xhr.open("GET", path + window.location.search);
    xhr.send();
}
"""

INLINE = """
<script>
var searchTerms = (new URLSearchParams(window.location.search)).get('search');
document.write('<img src="/tracker.gif?searchTerms='+searchTerms+'">');
</script>
"""


def test_inline_dom_script_keeps_the_source_and_sink():
    scripts = collect_dom_scripts(INLINE, "https://lab.example/?search=a", fetch=None)
    assert len(scripts) == 1
    assert scripts[0].sink == "document.write"
    assert "location.search" in scripts[0].source
    assert "get('search')" in scripts[0].body


def test_external_search_results_file_is_evidence(monkeypatch):
    def fetch(url: str) -> str:
        assert url.endswith("/resources/js/searchResults.js")
        return SEARCH_JS

    monkeypatch.setattr(
        "app.services.dom_script_evidence.fetch_script",
        fetch,
    )
    transaction = HttpTransaction.model_validate(
        {
            "request": {
                "method": "GET",
                "url": "https://lab.example/?search=gbgb",
            },
            "response": {
                "status_code": 200,
                "headers": {"Content-Type": "text/html"},
                "body": "<script src='/resources/js/searchResults.js'></script>",
            },
        }
    )

    findings = LLMAnalyzer(_NoCall()).analyze(transaction)

    sink = next(
        item for item in findings if item.weakness == "DOM Sink searchResults.js"
    )
    script = sink.evidence[0]
    assert "eval(" in script.description
    assert "window.location.search" in script.description
    assert script.location.endswith("searchResults.js")


class _NoCall:
    def generate(self, prompt: str) -> str:
        raise AssertionError(prompt)
