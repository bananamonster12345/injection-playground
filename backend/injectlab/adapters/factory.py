from __future__ import annotations

from ..config import Settings
from .base import ModelAdapter
from .ollama import OllamaAdapter
from .openai_compat import OpenAICompatAdapter


def make_adapter(settings: Settings) -> ModelAdapter:
    if settings.backend == "ollama":
        return OllamaAdapter(settings.model, settings.ollama_url, settings.request_timeout_s)
    if settings.backend == "openai":
        return OpenAICompatAdapter(settings.model, settings.openai_url, settings.openai_api_key,
                                   settings.request_timeout_s)
    raise ValueError(f"unknown backend {settings.backend!r}")
