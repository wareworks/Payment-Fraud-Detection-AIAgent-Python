"""Local LLM adapter implementations."""

from fraud_detection.adapters.outbound.llm.ollama import (
    OllamaSettings,
    OllamaTransactionAdvisor,
)

__all__ = ["OllamaSettings", "OllamaTransactionAdvisor"]
