import json
import os
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import pytest

from backend.app.core.config import Settings, get_settings
from backend.app.services.ai.base_provider import AIProviderError
from backend.app.services.ai.gemini_provider import GeminiProvider, GeminiProviderError
from backend.app.services.ai.provider_factory import DisabledAIProvider, get_ai_provider
from backend.app.services.ai.secure_code_lm import SecureCodeLM


def test_gemini_missing_api_key_is_explicit() -> None:
    settings = Settings(
        llm_provider="gemini",
        gemini_model="gemini-3.5-flash-lite",
        gemini_api_key=None,
    )
    provider = GeminiProvider(settings)
    health = provider.health()
    assert health["provider"] == "gemini"
    assert health["configured"] is False
    assert health["status"] == "missing_api_key"
    with pytest.raises(GeminiProviderError, match="GEMINI_API_KEY"):
        provider.generate([{"role": "user", "content": "test"}])


def test_gemini_request_uses_header_auth_and_json_mime_type() -> None:
    api_key = "AIzaTestOnlyFakeKeyDoNotUse12345"
    settings = Settings(
        llm_provider="gemini",
        gemini_model="gemini-3.5-flash-lite",
        gemini_api_key=api_key,
        gemini_timeout_seconds=25,
    )
    provider = GeminiProvider(settings)

    class MockResponse:
        def __enter__(self) -> "MockResponse":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            return json.dumps({
                "candidates": [{
                    "content": {
                        "parts": [{"text": '{"summary":"ok","candidates":[]}'}],
                    },
                }],
            }).encode("utf-8")

    def fake_urlopen(req: object, timeout: int) -> MockResponse:
        assert req.full_url == (
            "https://generativelanguage.googleapis.com/v1beta/models/"
            "gemini-3.5-flash-lite:generateContent"
        )
        assert api_key not in req.full_url
        assert req.get_header("X-goog-api-key") == api_key
        assert timeout == 25
        body = json.loads(req.data.decode("utf-8"))
        assert body["systemInstruction"]["parts"][0]["text"] == "Return JSON."
        assert body["contents"][0]["role"] == "user"
        assert body["generationConfig"]["responseMimeType"] == "application/json"
        return MockResponse()

    with patch(
        "backend.app.services.ai.gemini_provider.request.urlopen",
        side_effect=fake_urlopen,
    ):
        output = provider.generate(
            [
                {"role": "system", "content": "Return JSON."},
                {"role": "user", "content": "Analyze code."},
            ],
            response_format="json",
        )
    assert output == '{"summary":"ok","candidates":[]}'


@pytest.mark.parametrize(
    ("error", "expected_message"),
    [
        (HTTPError("https://generativelanguage.googleapis.com/v1beta", 401, "unauthorized", None, None), "rejected"),
        (HTTPError("https://generativelanguage.googleapis.com/v1beta", 403, "forbidden", None, None), "rejected"),
        (HTTPError("https://generativelanguage.googleapis.com/v1beta", 404, "not found", None, None), "not found"),
        (HTTPError("https://generativelanguage.googleapis.com/v1beta", 429, "rate limit", None, None), "quota"),
        (HTTPError("https://generativelanguage.googleapis.com/v1beta", 400, "bad request", None, None), "payload"),
        (URLError(TimeoutError("timed out")), "unavailable or the response was invalid"),
    ],
)
def test_gemini_errors_never_leak_api_key(error: Exception, expected_message: str) -> None:
    api_key = "AIzaPrivateKeyNeverExpose99999"
    provider = GeminiProvider(Settings(llm_provider="gemini", gemini_api_key=api_key))
    with patch(
        "backend.app.services.ai.gemini_provider.request.urlopen",
        side_effect=error,
    ), pytest.raises(GeminiProviderError) as raised:
        provider.generate([{"role": "user", "content": "test"}])

    assert expected_message in str(raised.value)
    assert api_key not in str(raised.value)


def test_gemini_empty_or_blocked_candidates_raise_provider_error() -> None:
    provider = GeminiProvider(Settings(llm_provider="gemini", gemini_api_key="test-key"))

    class EmptyCandidatesResponse:
        def __enter__(self) -> "EmptyCandidatesResponse":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"candidates":[]}'

    with patch(
        "backend.app.services.ai.gemini_provider.request.urlopen",
        return_value=EmptyCandidatesResponse(),
    ), pytest.raises(GeminiProviderError, match="no usable message content"):
        provider.generate([{"role": "user", "content": "test"}])


def test_gemini_retries_one_transient_service_error() -> None:
    provider = GeminiProvider(Settings(llm_provider="gemini", gemini_api_key="test-key"))
    calls = 0

    class Response:
        def __enter__(self) -> "Response":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"candidates":[{"content":{"parts":[{"text":"ok"}]}}]}'

    def fake_urlopen(*args: object, **kwargs: object) -> Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise HTTPError("https://example.test", 503, "unavailable", None, None)
        return Response()

    with patch("backend.app.services.ai.gemini_provider.time.sleep"), patch(
        "backend.app.services.ai.gemini_provider.request.urlopen",
        side_effect=fake_urlopen,
    ):
        assert provider.generate([{"role": "user", "content": "test"}]) == "ok"

    assert calls == 2


def test_provider_factory_and_env_aliases(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("backend.app.core.config.load_dotenv", lambda *args, **kwargs: False)
    monkeypatch.setenv("LLM_PROVIDER", "google")
    monkeypatch.setenv("GOOGLE_API_KEY", "AIzaGoogleFallbackKey12345")
    monkeypatch.setenv("GEMINI_API_KEY", "")
    monkeypatch.setenv("LLM_MODEL", "gemini-2.5-pro")
    monkeypatch.setenv("GEMINI_MODEL", "")

    settings = get_settings()
    assert settings.llm_provider == "gemini"
    assert settings.gemini_api_key == "AIzaGoogleFallbackKey12345"
    assert settings.gemini_model == "gemini-2.5-pro"

    provider = get_ai_provider(settings)
    assert isinstance(provider, GeminiProvider)

    disabled = get_ai_provider(Settings(llm_provider="none", gemini_api_key="still-ignored"))
    assert isinstance(disabled, DisabledAIProvider)
    with pytest.raises(AIProviderError, match="disabled"):
        disabled.generate([{"role": "user", "content": "test"}])


@pytest.mark.skipif(
    not get_settings().gemini_api_key,
    reason="Live Google AI Studio inference test requires GEMINI_API_KEY or GOOGLE_API_KEY.",
)
def test_live_google_ai_studio_vulnerability_analysis() -> None:
    loaded = get_settings()
    settings = Settings(
        llm_provider="gemini",
        gemini_api_key=loaded.gemini_api_key,
        gemini_model=loaded.gemini_model,
        gemini_base_url=loaded.gemini_base_url,
        gemini_timeout_seconds=30,
    )
    lm = SecureCodeLM(settings)
    review = lm.review_code(
        "python",
        "import sqlite3\n"
        "def get_user(conn, username):\n"
        "    return conn.execute('SELECT * FROM users WHERE name = ' + username).fetchall()\n",
    )
    assert review.ai_generated is True
    assert review.candidates
    assert any("sql" in item.vulnerability_type.lower() for item in review.candidates)
