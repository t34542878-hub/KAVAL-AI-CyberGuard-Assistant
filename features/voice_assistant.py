"""AI Voice Assistant with Tamil and English STT, TTS, and chat."""

from __future__ import annotations

import io

import speech_recognition as sr
import streamlit as st
from gtts import gTTS

from config import SUPPORTED_LANGUAGES, get_logger, is_degraded_mode
from core.database import add_chat_message, get_chat_history
from core.gemini_client import generate_text
from core.privacy_guard import scan_and_redact

logger = get_logger(__name__)

_FALLBACK_REPLY_EN = (
    "I am running in local mode without an AI key. "
    "Use Scam Detector, URL Checker, or App Permissions for detailed checks, "
    "and never share your OTP, UPI PIN, CVV, or password."
)

_FALLBACK_REPLY_TA = (
    "AI விசை இல்லாமல் உள்ளூர் முறையில் இயங்குகிறேன். "
    "Scam Detector அல்லது URL Checker பயன்படுத்தவும். "
    "OTP, UPI PIN, CVV அல்லது கடவுச்சொல்லை ஒருபோதும் பகிராதீர்கள்."
)


def transcribe_audio_bytes(audio_bytes: bytes, language: str = "English") -> tuple[str | None, str | None]:
    """Transcribe WAV/audio bytes using SpeechRecognition. Returns (transcript, error_message)."""
    recognizer = sr.Recognizer()
    lang_code = "ta-IN" if language == "Tamil" else "en-IN"
    try:
        with sr.AudioFile(io.BytesIO(audio_bytes)) as source:
            audio_data = recognizer.record(source)
        text = recognizer.recognize_google(audio_data, language=lang_code)
        return text, None
    except sr.UnknownValueError:
        return None, "No speech detected. Please speak clearly and try again."
    except sr.RequestError:
        return None, "Speech service is unreachable right now. You can type your question instead."
    except Exception as exc:  # noqa: BLE001
        logger.warning("STT error: %s", type(exc).__name__)
        return None, "Could not process the audio recording. Please try typing your question."


def synthesize_speech(text: str, language: str = "English") -> bytes | None:
    """Generate MP3 audio bytes using gTTS."""
    lang_code = SUPPORTED_LANGUAGES.get(language, "en")
    try:
        tts = gTTS(text=text, lang=lang_code)
        buf = io.BytesIO()
        tts.write_to_fp(buf)
        buf.seek(0)
        return buf.read()
    except Exception as exc:  # noqa: BLE001
        logger.warning("TTS error: %s", type(exc).__name__)
        return None


def _get_assistant_reply(user_text: str, language: str) -> str:
    """Fetch a calm, short reply from Gemini or return a safe fallback."""
    fallback = _FALLBACK_REPLY_TA if language == "Tamil" else _FALLBACK_REPLY_EN
    if is_degraded_mode():
        return fallback
    system_prompt = (
        f"You are KAVAL AI, a calm and friendly digital safety guide. "
        f"Reply in {language} using simple, short sentences. "
        f"Never ask for OTP, UPI PIN, CVV, or passwords."
    )
    return generate_text(user_text, system_instruction=system_prompt, fallback_text=fallback)


def render_voice_assistant(default_language: str = "English") -> None:
    """Render the Voice Assistant Streamlit page."""
    st.markdown("## Voice Assistant")
    st.caption("Ask safety questions by typing or speaking in English or Tamil.")

    language = st.radio(
        "Response language",
        ["English", "Tamil"],
        index=0 if default_language == "English" else 1,
        horizontal=True,
    )

    history = get_chat_history(limit=30)
    for msg in history:
        with st.chat_message(msg["role"]):
            st.write(msg["message"])
            if msg["role"] == "assistant":
                if st.button("🔊 Listen", key=f"tts_{msg['id']}"):
                    audio_bytes = synthesize_speech(msg["message"], msg["language"])
                    if audio_bytes:
                        st.audio(audio_bytes, format="audio/mp3")
                    else:
                        st.info("Audio playback is unavailable right now.")

    st.markdown("---")
    st.caption("Voice input (browser audio is sent to an online speech service for transcription).")
    audio_file = st.audio_input("Record your question") if hasattr(st, "audio_input") else None
    if audio_file is not None:
        raw_bytes = audio_file.getvalue()
        transcript, err = transcribe_audio_bytes(raw_bytes, language=language)
        if err:
            st.warning(err)
        elif transcript:
            st.session_state["pending_transcript"] = transcript

    if "pending_transcript" in st.session_state and st.session_state["pending_transcript"]:
        edited = st.text_input(
            "Voice transcript — review before sending",
            value=st.session_state["pending_transcript"],
        )
        col1, col2 = st.columns([1, 4])
        with col1:
            if st.button("Use this", type="primary"):
                st.session_state["voice_send_text"] = edited
                st.session_state["pending_transcript"] = ""
                st.rerun()
        with col2:
            if st.button("Clear transcript"):
                st.session_state["pending_transcript"] = ""
                st.rerun()

    typed_prompt = st.chat_input("Ask about a message, link, or app...")
    outgoing = typed_prompt or st.session_state.pop("voice_send_text", None)

    if outgoing:
        privacy = scan_and_redact(outgoing)
        if privacy.has_sensitive_data:
            st.warning(
                f"Privacy Guard blocked/redacted sensitive data ({', '.join(privacy.detected_types)})."
            )
        safe_msg = privacy.redacted_text
        add_chat_message("user", language, safe_msg, audio_used=bool(audio_file))
        reply = _get_assistant_reply(safe_msg, language)
        add_chat_message("assistant", language, reply, audio_used=False)
        st.rerun()
