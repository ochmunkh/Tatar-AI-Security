from __future__ import annotations

from tais.connectors.openai_compat import OpenAICompatConnector
from tais.schemas.auth_record import CostType


class OllamaConnector(OpenAICompatConnector):
    """Local Ollama through its OpenAI-compatible endpoint. No API cost -> request_limit only."""
    name = "ollama"
    provider = "ollama"
    cost_type = CostType.LOCAL
    DEFAULT_BASE = "http://localhost:11434/v1"

    def __init__(self, model: str, base_url: str = DEFAULT_BASE, **kw):
        super().__init__(base_url, model, api_key=None, **kw)
