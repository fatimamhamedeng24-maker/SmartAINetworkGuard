"""Mocked tests for AI response validation and error handling.

These use a fake HTTP layer. They do NOT prove that Gemini works.
"""

import json

import pytest

import ai_engine
from ai_engine import (
    AIError, GeminiClient, normalize_analysis, normalize_website, parse_json_text,
)


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


def gemini_answer(payload):
    return FakeResponse(200, {"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]})


def one_app():
    return [{"id": "a1", "name": "Demo", "exe_name": "demo.exe", "publisher": ""}]


def test_normalize_analysis_filters_unknown_ids_and_categories():
    data = {
        "task_summary": "Study Machine Learning",
        "applications": [
            {"id": "a1", "category": "required", "reason": "Needed for the task"},
            {"id": "zz", "category": "Distracting", "reason": "Unknown id"},
            {"id": "a1", "category": "Unrelated", "reason": "Duplicate id"},
            {"id": "a2", "category": "weird", "reason": "Bad category"},
        ],
        "websites": [
            {"domain": "https://www.youtube.com/watch?v=1", "useful": True, "reason": "Tutorials"},
            {"domain": "not a domain"},
        ],
    }
    result = normalize_analysis(data, {"a1", "a2"})
    assert [item["id"] for item in result["applications"]] == ["a1", "a2"]
    assert result["applications"][0]["category"] == "Required"
    assert result["applications"][1]["category"] == "Uncertain"
    assert result["websites"][0]["domain"] == "youtube.com"


def test_normalize_analysis_rejects_empty_application_list():
    with pytest.raises(Exception):
        normalize_analysis({"applications": []}, {"a1"})


@pytest.mark.parametrize("value,expected", [
    ("youtube.com", "youtube.com"),
    ("https://www.GitHub.com/some/path", "github.com"),
    ("ftp://example.com", None),
    ("not a domain", None),
    ("", None),
])
def test_normalize_website(value, expected):
    site = normalize_website(value)
    assert (site["domain"] if site else None) == expected


def test_parse_json_text_accepts_code_fences():
    assert parse_json_text('```json\n{"a": 1}\n```') == {"a": 1}
    assert parse_json_text('Here you go: {"a": 2} thanks') == {"a": 2}


def test_analyze_task_retries_malformed_json_then_succeeds():
    answers = [
        FakeResponse(200, {"candidates": [{"content": {"parts": [{"text": "not json"}]}}]}),
        gemini_answer({
            "task_summary": "Fine",
            "applications": [{"id": "a1", "category": "Helpful", "reason": "Useful tool"}],
            "websites": [],
        }),
    ]
    calls = []

    def fake_post(url, headers=None, **kwargs):
        calls.append(url)
        return answers.pop(0)

    client = GeminiClient("test-key", http_post=fake_post, sleep=lambda seconds: None)
    result = client.analyze_task("Study for an exam", one_app())
    assert result["applications"][0]["category"] == "Helpful"
    assert len(calls) == 2


def test_analyze_task_retries_rate_limit_once():
    answers = [
        FakeResponse(429, {}),
        gemini_answer({
            "task_summary": "Fine",
            "applications": [{"id": "a1", "category": "Required", "reason": "Needed"}],
            "websites": [],
        }),
    ]
    sleeps = []
    client = GeminiClient(
        "test-key", http_post=lambda *args, **kwargs: answers.pop(0), sleep=sleeps.append
    )
    result = client.analyze_task("Write the report", one_app())
    assert result["applications"][0]["category"] == "Required"
    assert sleeps == [4]


def test_analyze_task_reports_invalid_key():
    client = GeminiClient("bad-key", http_post=lambda *args, **kwargs: FakeResponse(401, {}))
    with pytest.raises(AIError) as error:
        client.analyze_task("Study", one_app())
    assert "API key" in str(error.value)


def test_analyze_task_requires_a_key(monkeypatch):
    monkeypatch.setattr(ai_engine, "load_api_key", lambda: "")
    client = GeminiClient("", http_post=lambda *args, **kwargs: FakeResponse(200, {}))
    with pytest.raises(AIError) as error:
        client.analyze_task("Study", one_app())
    assert "No Gemini API key" in str(error.value)


def test_connection_test_uses_a_real_model_request():
    response = FakeResponse(200, {"candidates": [{"content": {"parts": [{"text": "OK"}]}}]})
    client = GeminiClient("key", model="gemini-flash-latest", http_post=lambda *args, **kwargs: response)
    assert "answered" in client.test_connection()


def test_connection_test_reports_model_removed_for_key():
    response = FakeResponse(404, None, text='{"error": {"message": "no longer available"}}')
    client = GeminiClient("key", model="gemini-flash-latest", http_post=lambda *args, **kwargs: response)
    with pytest.raises(AIError) as error:
        client.test_connection()
    assert "not available for your API key" in str(error.value)


def test_invalid_key_400_is_reported_as_key_error():
    response = FakeResponse(400, None, text='{"error": {"message": "API key not valid."}}')
    client = GeminiClient("bad-key", http_post=lambda *args, **kwargs: response)
    with pytest.raises(AIError) as error:
        client.analyze_task("Study", one_app())
    assert "API key" in str(error.value)
