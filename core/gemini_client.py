"""Google Gemini API wrapper with graceful offline fallback and JSON validation."""

from __future__ import annotations

import json
import re
from typing import Any

from config import GEMINI_API_KEY, GEMINI_MODEL, setup_logging

logger = setup_logging()


def is_gemini_available() -> bool:
    """Return True when a Gemini API key is configured."""
    return bool(GEMINI_API_KEY)


def _create_client() -> Any:
    """Instantiate the official google-genai client lazily."""
    from google import genai  # type: ignore[import-not-found]

    return genai.Client(api_key=GEMINI_API_KEY)


def _extract_json_block(text: str) -> dict[str, Any] | None:
    """Extract and parse a JSON object from a Gemini response string."""
    cleaned = text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, re.DOTALL)
    if fence_match:
        cleaned = fence_match.group(1)
    else:
        brace_match = re.search(r"\{.*\}", cleaned, re.DOTALL)
        if brace_match:
            cleaned = brace_match.group(0)

    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def generate_text(
    prompt: str,
    system_instruction: str = "",
) -> tuple[str | None, str | None]:
    """Generate plain text from Gemini.

    Returns (response_text, error_message). Never raises on missing keys or
    network errors so the app stays usable in degraded mode.
    """
    if not GEMINI_API_KEY:
        return None, "Gemini API key is not configured. Using local guidance mode."

    try:
        from google.genai import types  # type: ignore[import-not-found]

        client = _create_client()
        config_kwargs: dict[str, Any] = {"temperature": 0.3}
        if system_instruction:
            config_kwargs["system_instruction"] = system_instruction

        response = client.models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(**config_kwargs),
        )
        text = getattr(response, "text", None)
        if text and str(text).strip():
            return str(text).strip(), None
        return None, "Gemini returned an empty response. Falling back to local logic."
    except Exception as exc:  # noqa: BLE001
        logger.warning("Gemini generate_text failed: %s", type(exc).__name__)
        return None, "Could not reach Gemini AI right now. Using local logic instead."


def generate_json(
    prompt: str,
    system_instruction: str = "",
    required_keys: tuple[str, ...] = (),
) -> tuple[dict[str, Any] | None, str | None]:
    """Request structured JSON from Gemini, retrying once if parsing fails."""
    if not GEMINI_API_KEY:
        return None, "Gemini API key is not configured. Using local rules."

    json_prompt = (
        f"{prompt}\n\n"
        "Respond with ONLY a valid JSON object. Do not add markdown commentary."
    )
    for attempt in range(2):
        text, err = generate_text(
            json_prompt if attempt == 0 else json_prompt + "\nReturn strict JSON only.",
            system_instruction=system_instruction,
        )
        if err or not text:
            return None, err

        parsed = _extract_json_block(text)
        if parsed is not None and all(k in parsed for k in required_keys):
            return parsed, None
        logger.info("Gemini JSON parse attempt %d failed", attempt + 1)

    return None, "AI response could not be parsed. Using local rule-based result."
