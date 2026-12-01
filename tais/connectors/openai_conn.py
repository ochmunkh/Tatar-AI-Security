from __future__ import annotations

from tais.connectors.openai_compat import OpenAICompatConnector
from tais.schemas.auth_record import CostType


class OpenAIConnector(OpenAICompatConnector):
    name = "openai"
    provider = "openai"
    cost_type = CostType.REMOTE
    DEFAULT_BASE = "https://api.openai.com/v1"

    def __init__(self, model: str, api_key: str, base_url: str = DEFAULT_BASE, **kw):
        if not api_key:
            raise ValueError("OpenAIConnector needs an API key (read it from an environment variable)")
        super().__init__(base_url, model, api_key=api_key, **kw)
