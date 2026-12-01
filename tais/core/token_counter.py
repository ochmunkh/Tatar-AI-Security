from __future__ import annotations

import math
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional


@dataclass
class TokenEstimate:
    tokens: int
    exact: bool
    warning: Optional[str] = None


class TokenCountStrategy(ABC):
    @abstractmethod
    def estimate(self, text: str, model: Optional[str] = None) -> TokenEstimate: ...


class CharEstimator(TokenCountStrategy):
    def __init__(self, provider: str = "unknown"):
        self.provider = provider

    def estimate(self, text: str, model: Optional[str] = None) -> TokenEstimate:
        return TokenEstimate(
            math.ceil(len(text) / 4), False,
            f"Estimator not available for provider '{self.provider}' — character/4 estimate",
        )


class OpenAITokenizer(TokenCountStrategy):
    """tiktoken when installed and usable offline; otherwise falls back to char/4."""

    def estimate(self, text: str, model: Optional[str] = None) -> TokenEstimate:
        try:
            import tiktoken
            try:
                enc = tiktoken.encoding_for_model(model or "gpt-4o-mini")
            except KeyError:
                enc = tiktoken.get_encoding("o200k_base")
            return TokenEstimate(len(enc.encode(text)), True)
        except Exception:
            return CharEstimator("openai").estimate(text, model)


def get_counter(provider: str) -> TokenCountStrategy:
    return OpenAITokenizer() if provider == "openai" else CharEstimator(provider)
