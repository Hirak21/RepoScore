"""Optional LLM enrichment layer (strictly grounded, never required)."""

from .provider import LLMProvider, LLMResponse, LLMUnavailable, extract_json
from .synthesizer import SynthesisResult, Synthesizer, build_payload, select_evidence

__all__ = [
    "LLMProvider",
    "LLMResponse",
    "LLMUnavailable",
    "SynthesisResult",
    "Synthesizer",
    "build_payload",
    "extract_json",
    "select_evidence",
]
