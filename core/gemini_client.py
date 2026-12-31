"""Google Gemini API wrapper with graceful fallback when key or network is unavailable."""

from __future__ import annotations

import json
import re
from typing import Any

from config import GEMINI_API_KEY, GEMINI_MODEL, NETWORK_TIMEOUT_SECONDS, get_logger

logger = get_logger(__name__)


def _extract_json_block(text: str) -> dict[str, Any] | None:
    """Extract and parse a JSON object from model output."""
    cleaned = text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1)
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def generate_text(
    prompt: str,
    system_instruction: str = "",
    fallback_text: str = "",
) -> str:
    """Generate a plain-text response from Gemini, or return fallback_text on failure."""
    if not GEMINI_API_KEY:
        return fallback_text

    try:
        from google import genai
        from google.genai import types

        client = genai.Client(
            api_key=GEMINI_API_KEY,
            http_options={"timeout": NETWORK_TIMEOUT_SECONDS * 1000},
        )
        config = (
            types.GenerateContentConfig(system_instruction=system_instruction)
            if system_instruction
            else None
        )
        response = client.models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt,
            config=config,
        )
        text = getattr(response, "text", "") or ""
        return text.strip() or fallback_text
    except Exception as exc:  # noqa: BLE001
        logger.warning("Gemini text generation failed: %s", type(exc).__name__)
        return fallback_text


def generate_json(
    prompt: str,
    system_instruction: str = "",
) -> dict[str, Any] | None:
    """Request structured JSON from Gemini, retrying once if parsing fails."""
    if not GEMINI_API_KEY:
        return None

    for attempt in range(2):
        raw = generate_text(prompt, system_instruction=system_instruction)
        if not raw:
            return None
        parsed = _extract_json_block(raw)
        if parsed is not None:
            return parsed
        logger.info("Gemini JSON parse failed on attempt %d", attempt + 1)
    return None
