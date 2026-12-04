import json
from typing import Any
from urllib import request
from urllib.error import HTTPError, URLError

from backend.app.core.config import Settings
from backend.app.services.ai.base_provider import AIProvider, AIProviderError


class OllamaProviderError(AIProviderError):
    pass


class OllamaCloudProvider(AIProvider):
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.base_url = settings.ollama_base_url.rstrip("/")
        self.model = settings.ollama_model
        self.api_key = settings.ollama_api_key
        self.timeout = settings.ollama_timeout_seconds

    def generate(self, messages: list[dict[str, str]], response_format: str = "text") -> str:
        if self.base_url.endswith("/v1") and not self.api_key:
            raise OllamaProviderError("OLLAMA_API_KEY is not configured")
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
        }
        if self.base_url.endswith("/v1"):
            endpoint = f"{self.base_url}/chat/completions"
            if response_format == "json":
                payload["response_format"] = {"type": "json_object"}
        else:
            endpoint = f"{self.base_url.rstrip('/')}/api/chat"
            if response_format == "json":
                payload["format"] = "json"
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = request.Request(
            endpoint,
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with request.urlopen(req, timeout=self.timeout) as response:
                result = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            if exc.code in (401, 403):
                raise OllamaProviderError("Ollama Cloud rejected the configured API key") from exc
            if exc.code == 404:
                raise OllamaProviderError("Ollama model or endpoint was not found") from exc
            raise OllamaProviderError(f"Ollama Cloud request failed with HTTP {exc.code}") from exc
        except (URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise OllamaProviderError("Ollama Cloud is unavailable or the response was invalid") from exc

        try:
            if "choices" in result:
                content = result["choices"][0]["message"]["content"]
            else:
                content = result["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise OllamaProviderError("Ollama returned no usable message content") from exc
        if not isinstance(content, str) or not content.strip():
            raise OllamaProviderError("Ollama Cloud returned an empty response")
        return content

    def health(self) -> dict[str, Any]:
        cloud_url = self.base_url.endswith("/v1")
        configured = bool(self.api_key) if cloud_url else True
        status = "configured" if configured else "missing_api_key"
        return {
            "provider": "ollama",
            "model": self.model,
            "configured": configured,
            "base_url": self.base_url,
            "status": status,
        }
