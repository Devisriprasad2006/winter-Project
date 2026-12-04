import json
from typing import Any
from urllib import request
from urllib.error import HTTPError, URLError

from backend.app.core.config import Settings
from backend.app.services.ai.base_provider import AIProvider, AIProviderError


class GeminiProviderError(AIProviderError):
    pass


class GeminiProvider(AIProvider):
    """Google AI Studio (Gemini API) provider using server-side API key authentication."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.base_url = settings.gemini_base_url.rstrip("/")
        self.model = settings.gemini_model
        self.api_key = settings.gemini_api_key
        self.timeout = settings.gemini_timeout_seconds

    def generate(self, messages: list[dict[str, str]], response_format: str = "text") -> str:
        if not self.api_key:
            raise GeminiProviderError("GEMINI_API_KEY is not configured")

        system_parts: list[dict[str, str]] = []
        contents: list[dict[str, Any]] = []
        for message in messages:
            role = str(message.get("role", "user")).lower()
            text = str(message.get("content", ""))
            if not text:
                continue
            if role == "system":
                system_parts.append({"text": text})
            else:
                gemini_role = "model" if role == "assistant" else "user"
                contents.append({"role": gemini_role, "parts": [{"text": text}]})

        if not contents:
            raise GeminiProviderError("Gemini request requires at least one user message")

        generation_config: dict[str, Any] = {"temperature": 0.1}
        if response_format == "json":
            generation_config["responseMimeType"] = "application/json"

        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": generation_config,
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": system_parts}

        endpoint = f"{self.base_url}/models/{self.model}:generateContent"
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": self.api_key,
        }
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
            if exc.code in (429, 503):
                import time
                time.sleep(1.0)
                try:
                    with request.urlopen(req, timeout=self.timeout) as retry_resp:
                        result = json.loads(retry_resp.read().decode("utf-8"))
                except HTTPError as retry_exc:
                    if retry_exc.code == 429:
                        raise GeminiProviderError("Google AI Studio rate limit or quota exceeded") from retry_exc
                    raise GeminiProviderError(f"Google AI Studio request failed with HTTP {retry_exc.code}") from retry_exc
            elif exc.code in (401, 403):
                raise GeminiProviderError("Google AI Studio rejected the configured API key") from exc
            elif exc.code == 404:
                raise GeminiProviderError("Configured Gemini model or endpoint was not found") from exc
            elif exc.code == 400:
                raise GeminiProviderError("Google AI Studio rejected the request payload") from exc
            else:
                raise GeminiProviderError(f"Google AI Studio request failed with HTTP {exc.code}") from exc
        except (URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise GeminiProviderError("Google AI Studio is unavailable or the response was invalid") from exc

        try:
            candidates = result["candidates"]
            if not isinstance(candidates, list) or not candidates:
                raise KeyError("candidates")
            first = candidates[0]
            parts = first["content"]["parts"]
            text_segments = [
                part["text"]
                for part in parts
                if isinstance(part, dict) and isinstance(part.get("text"), str)
            ]
            content = "".join(text_segments)
        except (KeyError, IndexError, TypeError) as exc:
            raise GeminiProviderError("Google AI Studio returned no usable message content") from exc

        if not content.strip():
            raise GeminiProviderError("Google AI Studio returned an empty response")
        return content

    def health(self) -> dict[str, Any]:
        configured = bool(self.api_key)
        return {
            "provider": "gemini",
            "model": self.model,
            "configured": configured,
            "base_url": self.base_url,
            "status": "configured" if configured else "missing_api_key",
        }
