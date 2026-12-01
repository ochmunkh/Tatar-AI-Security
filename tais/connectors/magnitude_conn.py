from __future__ import annotations

from tais.connectors.ollama_conn import OllamaConnector


class MagnitudeConnector(OllamaConnector):
    """Local OpenAI-compatible server (design default port 11435). Only the base URL differs from Ollama."""
    name = "magnitude"
    provider = "magnitude"
    DEFAULT_BASE = "http://localhost:11435/v1"

    def __init__(self, model: str, base_url: str = DEFAULT_BASE, **kw):
        super().__init__(model, base_url=base_url, **kw)
