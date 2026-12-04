from typing import Any

from backend.app.core.config import Settings
from backend.app.services.ai.base_provider import AIProvider, AIProviderError
from backend.app.services.ai.gemini_provider import GeminiProvider
from backend.app.services.ai.ollama_provider import OllamaCloudProvider


class DisabledAIProvider(AIProvider):
    """Explicit placeholder provider when LLM_PROVIDER=none."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def generate(self, messages: list[dict[str, str]], response_format: str = "text") -> str:
        raise AIProviderError("AI provider is disabled (LLM_PROVIDER=none)")

    def health(self) -> dict[str, Any]:
        return {
            "provider": "none",
            "model": None,
            "configured": False,
            "status": "disabled",
        }


def get_ai_provider(settings: Settings) -> AIProvider:
    active = settings.active_llm_provider
    if active == "gemini":
        return GeminiProvider(settings)
    if active == "ollama":
        return OllamaCloudProvider(settings)
    return DisabledAIProvider(settings)
