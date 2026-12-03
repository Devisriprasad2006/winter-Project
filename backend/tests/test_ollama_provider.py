import json
from unittest.mock import patch

from backend.app.core.config import Settings
from backend.app.services.ai.ollama_provider import OllamaCloudProvider, OllamaProviderError


def test_missing_api_key_is_explicit() -> None:
    settings = Settings(
        ollama_base_url="https://ollama.com/v1",
        ollama_model="deepseek-v4.1-flash",
        ollama_api_key=None,
    )
    provider = OllamaCloudProvider(settings)
    assert provider.health()["status"] == "missing_api_key"
    try:
        provider.generate([{"role": "user", "content": "test"}])
        raise AssertionError("Missing key should raise")
    except OllamaProviderError as exc:
        assert "OLLAMA_API_KEY" in str(exc)


def test_mocked_ollama_cloud_response() -> None:
    settings = Settings(
        ollama_base_url="https://ollama.com/v1",
        ollama_model="deepseek-v4.1-flash",
        ollama_api_key="test-only-not-a-real-key",
    )
    provider = OllamaCloudProvider(settings)

    class MockResponse:
        def __enter__(self) -> "MockResponse":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"choices":[{"message":{"content":"{\\\"explanation\\\":\\\"test\\\"}"}}]}'

    with patch(
        "backend.app.services.ai.ollama_provider.request.urlopen",
        return_value=MockResponse(),
    ):
        content = provider.generate([{"role": "user", "content": "test"}], "json")

    assert '"explanation"' in content


def test_mocked_local_ollama_uses_native_json_format_without_api_key() -> None:
    provider = OllamaCloudProvider(Settings(
        ollama_base_url="http://127.0.0.1:11434",
        ollama_model="qwen2.5-coder:7b",
        ollama_api_key=None,
    ))

    class MockResponse:
        def __enter__(self) -> "MockResponse":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self) -> bytes:
            return b'{"message":{"content":"{\\"summary\\":\\"ok\\"}"}}'

    def fake_urlopen(req: object, timeout: int) -> MockResponse:
        assert req.full_url == "http://127.0.0.1:11434/api/chat"
        assert req.get_header("Authorization") is None
        assert timeout == 30
        assert json.loads(req.data.decode("utf-8"))["format"] == "json"
        return MockResponse()

    with patch(
        "backend.app.services.ai.ollama_provider.request.urlopen",
        side_effect=fake_urlopen,
    ):
        assert provider.generate([{"role": "user", "content": "test"}], "json") == '{"summary":"ok"}'
