from abc import ABC, abstractmethod
from typing import Any


class AIProviderError(RuntimeError):
    """Base error raised when an LLM provider fails or is unconfigured."""


class AIProvider(ABC):
    @abstractmethod
    def generate(self, messages: list[dict[str, str]], response_format: str = "text") -> str:
        """Generate a provider response without exposing provider credentials."""
        raise NotImplementedError

    @abstractmethod
    def health(self) -> dict[str, Any]:
        """Return provider availability metadata without secrets."""
        raise NotImplementedError
