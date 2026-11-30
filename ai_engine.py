"""Gemini AI task analysis.

Only the task text and small application details are sent to Gemini.
Every answer is validated. Format errors are retried, API errors are
turned into short messages, and unknown application ids are ignored.
"""

from __future__ import annotations

import json
import re
import time
from urllib.parse import urlparse

import keyring
import requests

from utils import DEFAULT_MODEL, MODEL_CHOICES, logger

GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
CATEGORIES = ("Required", "Helpful", "Distracting", "Unrelated", "Uncertain")
MAX_APPS_SENT = 120
MAX_WEBSITES = 8
MAX_ATTEMPTS = 3

KEYRING_SERVICE = "SmartAINetworkGuard"
KEYRING_USER = "gemini_api_key"

SYSTEM_PROMPT = """You are the planning AI inside a Windows focus app.
The user describes a task. You receive the installed applications, each with a stable id.
Classify every application into exactly one category:
Required (explicitly needed), Helpful (may support the task),
Distracting (likely to interrupt), Unrelated (not needed, not distracting),
Uncertain (not enough information).
Think about the specific task. A chat app can be Required for teamwork but
Distracting for study. Use only ids from the input list and never invent apps.
Give a short reason of at most 12 words. Suggest relevant websites (domains only)
as advisory tips. Return ONLY JSON that matches the schema."""

RESPONSE_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "task_summary": {"type": "STRING"},
        "applications": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "id": {"type": "STRING"},
                    "category": {"type": "STRING", "enum": list(CATEGORIES)},
                    "reason": {"type": "STRING"},
                },
                "required": ["id", "category", "reason"],
                "propertyOrdering": ["id", "category", "reason"],
            },
        },
        "websites": {
            "type": "ARRAY",
            "items": {
                "type": "OBJECT",
                "properties": {
                    "domain": {"type": "STRING"},
                    "useful": {"type": "BOOLEAN"},
                    "reason": {"type": "STRING"},
                },
                "required": ["domain", "useful", "reason"],
                "propertyOrdering": ["domain", "useful", "reason"],
            },
        },
    },
    "required": ["task_summary", "applications", "websites"],
    "propertyOrdering": ["task_summary", "applications", "websites"],
}


class AIError(Exception):
    """A short AI error that can be shown directly in the interface."""


class AIFormatError(AIError):
    """Gemini answered, but the JSON content was not usable."""


def _response_text(response) -> str:
    text = getattr(response, "text", "") or ""
    if not text:
        try:
            text = json.dumps(response.json())
        except Exception:
            return ""
    return text[:600].lower()


def _status_message(status: int, response) -> str:
    """Turn a Gemini HTTP error into a short message for the interface."""
    text = _response_text(response)
    if status in (401, 403) or "api_key_invalid" in text or "api key not valid" in text:
        return "The API key was rejected by Gemini. Check the key in Settings."
    if status == 404:
        return "This model is not available for your API key. Choose another model in Settings."
    if status == 429:
        return "Gemini rate limit reached. Try again shortly."
    if status in (500, 502, 503, 504):
        return "Gemini is temporarily unavailable. Try again later."
    if status == 400:
        return "Gemini rejected the request. Check the selected model in Settings."
    return f"Gemini returned an unexpected status ({status})."


def save_api_key(api_key: str) -> None:
    """Store the key in Windows Credential Manager through keyring."""
    try:
        if (api_key or "").strip():
            keyring.set_password(KEYRING_SERVICE, KEYRING_USER, api_key.strip())
        else:
            try:
                keyring.delete_password(KEYRING_SERVICE, KEYRING_USER)
            except keyring.errors.PasswordDeleteError:
                pass
    except Exception as exc:
        raise AIError("Could not save the API key in Windows Credential Manager.") from exc


def load_api_key() -> str:
    """Read the saved key. Returns an empty string when missing."""
    try:
        return keyring.get_password(KEYRING_SERVICE, KEYRING_USER) or ""
    except Exception as exc:
        logger.info("Credential Manager unavailable: %s", exc)
        return ""


def _short_text(value, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return " ".join(value.split())[:limit]


def normalize_website(value):
    """Turn an AI website suggestion into a safe domain, or None."""
    if isinstance(value, dict):
        raw = value.get("domain") or value.get("url") or value.get("website") or ""
        useful = value.get("useful")
        reason = value.get("reason", "")
    else:
        raw, useful, reason = value, None, ""
    if not isinstance(raw, str):
        return None
    text = raw.strip().lower()
    if not text or " " in text:
        return None
    if "://" not in text:
        text = "https://" + text
    parsed = urlparse(text)
    if parsed.scheme not in ("http", "https"):
        return None
    host = (parsed.hostname or "").lower().strip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or len(host) > 120:
        return None
    if not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}", host):
        return None
    return {
        "domain": host,
        "useful": useful if isinstance(useful, bool) else True,
        "reason": _short_text(reason, 120),
    }


def normalize_analysis(data, valid_ids: set[str]) -> dict:
    """Validate the AI JSON and keep only known, safe information."""
    if not isinstance(data, dict):
        raise AIFormatError("Gemini did not return a JSON object.")
    raw_apps = data.get("applications")
    if not isinstance(raw_apps, list) or not raw_apps:
        raise AIFormatError("Gemini did not return an application list.")

    applications, seen_ids = [], set()
    for entry in raw_apps:
        if not isinstance(entry, dict):
            continue
        app_id = str(entry.get("id", "")).strip()
        if app_id not in valid_ids or app_id in seen_ids:
            continue
        category = str(entry.get("category", "")).strip().title()
        if category not in CATEGORIES:
            category = "Uncertain"
        applications.append({
            "id": app_id,
            "category": category,
            "reason": _short_text(entry.get("reason"), 160),
        })
        seen_ids.add(app_id)
    if not applications:
        raise AIFormatError("Gemini returned no usable application classifications.")

    summary = _short_text(data.get("task_summary"), 400) or "The AI did not provide a summary."
    websites, seen_domains = [], set()
    if isinstance(data.get("websites"), list):
        for value in data["websites"]:
            site = normalize_website(value)
            if site is None or site["domain"] in seen_domains:
                continue
            seen_domains.add(site["domain"])
            websites.append(site)
            if len(websites) >= MAX_WEBSITES:
                break
    return {"task_summary": summary, "applications": applications, "websites": websites}


def parse_json_text(text: str):
    """Parse JSON that may be wrapped in a code fence or extra prose."""
    cleaned = (text or "").strip()
    if not cleaned:
        raise ValueError("Empty AI response")
    fenced = re.match(r"^```(?:json)?\s*(.*?)\s*```$", cleaned, re.S | re.I)
    if fenced:
        cleaned = fenced.group(1).strip()
    if not cleaned.startswith("{"):
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start < 0 or end <= start:
            raise ValueError("No JSON object found")
        cleaned = cleaned[start:end + 1]
    return json.loads(cleaned)


class GeminiClient:
    """Small Gemini REST client with validation and retries."""

    def __init__(self, api_key: str = "", model: str = DEFAULT_MODEL, timeout: int = 45,
                 http_post=None, sleep=None):
        self.api_key = (api_key or "").strip()
        self.model = (model or DEFAULT_MODEL).strip()
        self.timeout = timeout
        self._http_post = http_post or requests.post
        self._sleep = sleep or time.sleep

    def _key(self) -> str:
        key = self.api_key or load_api_key()
        if not key:
            raise AIError("No Gemini API key is configured. Open Settings and save your key.")
        return key

    def analyze_task(self, task: str, apps: list[dict]) -> dict:
        """Send the task and installed applications to Gemini."""
        task = (task or "").strip()[:2000]
        if len(task) < 3:
            raise AIError("Please describe the task in a few words.")
        if not apps:
            raise AIError("No applications were discovered yet. Refresh the application list first.")

        app_payload = [
            {
                "id": app.get("id", ""),
                "name": app.get("name", ""),
                "executable": app.get("exe_name", ""),
                "publisher": app.get("publisher", ""),
            }
            for app in apps[:MAX_APPS_SENT]
        ]
        valid_ids = {item["id"] for item in app_payload if item["id"]}
        if not valid_ids:
            raise AIError("No usable applications were found on this computer.")

        request_body = {
            "systemInstruction": {"parts": [{"text": SYSTEM_PROMPT}]},
            "contents": [{"role": "user", "parts": [{"text": json.dumps(
                {"task": task, "applications": app_payload}, ensure_ascii=False
            )}]}],
            "generationConfig": {
                "temperature": 0.2,
                "responseMimeType": "application/json",
                "responseSchema": RESPONSE_SCHEMA,
            },
        }
        url = f"{GEMINI_BASE_URL}/models/{self.model}:generateContent"
        headers = {"x-goog-api-key": self._key(), "Content-Type": "application/json"}

        service_retries = 0
        for _attempt in range(MAX_ATTEMPTS):
            try:
                response = self._http_post(url, headers=headers, json=request_body, timeout=self.timeout)
            except requests.Timeout as exc:
                raise AIError("Gemini did not answer in time. Check your internet connection.") from exc
            except requests.RequestException as exc:
                raise AIError("Could not reach Gemini. Check your internet connection.") from exc

            status = getattr(response, "status_code", 0)
            if status in (429, 500, 502, 503, 504) and service_retries < 1:
                service_retries += 1
                self._sleep(4 if status == 429 else 3)
                continue
            if status != 200:
                raise AIError(_status_message(status, response))

            text = self._extract_text(response)
            try:
                return normalize_analysis(parse_json_text(text), valid_ids)
            except (ValueError, TypeError, AIFormatError) as exc:
                logger.warning("Invalid Gemini answer (attempt %s): %s", _attempt + 1, exc)
        raise AIError("Gemini returned an invalid response after several attempts. Try again or change the model.")

    @staticmethod
    def _extract_text(response) -> str:
        try:
            data = response.json()
        except ValueError:
            return getattr(response, "text", "") or ""
        if isinstance(data, dict):
            feedback = data.get("promptFeedback") or {}
            if feedback.get("blockReason"):
                raise AIError("Gemini refused to analyze this task.")
            candidates = data.get("candidates") or []
            if candidates and isinstance(candidates[0], dict):
                parts = (candidates[0].get("content") or {}).get("parts") or []
                return "".join(part.get("text", "") for part in parts if isinstance(part, dict))
        return ""

    def test_connection(self) -> str:
        """Check the saved key and the selected model with a tiny request."""
        url = f"{GEMINI_BASE_URL}/models/{self.model}:generateContent"
        body = {"contents": [{"role": "user", "parts": [{"text": "Reply with the word OK."}]}]}
        try:
            response = self._http_post(
                url, headers={"x-goog-api-key": self._key(), "Content-Type": "application/json"},
                json=body, timeout=30,
            )
        except requests.Timeout as exc:
            raise AIError("Gemini did not answer in time. Check your internet connection.") from exc
        except requests.RequestException as exc:
            raise AIError("Could not reach Gemini. Check your internet connection.") from exc
        status = getattr(response, "status_code", 0)
        if status != 200:
            raise AIError(_status_message(status, response))
        if not self._extract_text(response).strip():
            raise AIError("Gemini answered but the reply was empty. Try again.")
        return f"Connected. Model {self.model} answered."
