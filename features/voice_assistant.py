"""AI Voice Assistant: bilingual (English & Tamil) chat with STT and gTTS audio."""

from __future__ import annotations

import io
from typing import Any

import streamlit as st

from config import SUPPORTED_LANGUAGES, VOICE_SYSTEM_PROMPT, setup_logging
from core.database import add_chat_message, get_chat_history
from core.gemini_client import generate_text, is_gemini_available
from core.privacy_guard import scan_sensitive_data

logger = setup_logging()


def _local_safety_reply(user_message: str, language: str) -> str:
    """Provide a calm, helpful reply when Gemini API is unavailable."""
    lower = user_message.lower()
    is_tamil = language == "Tamil"

    if any(
        w in lower for w in ("otp", "pin", "cvv", "password", "கடவுச்சொல்", "ஓடிபி")
    ):
        if is_tamil:
            return (
                "தயவுசெய்து உங்கள் OTP, UPI PIN, CVV அல்லது கடவுச்சொல்லை யாரிடமும் பகிர வேண்டாம். "
                "எந்த வங்கியும் அல்லது அரசு அலுவலகமும் இவற்றைக் கேட்காது."
            )
        return (
            "Please never share your OTP, UPI PIN, CVV, or password with anyone. "
            "No real bank or government office will ever ask for them."
        )

    if any(w in lower for w in ("link", "url", "click", "phish", "இணைப்பு", "லிங்க்")):
        if is_tamil:
            return (
                "சந்தேகமான இணைப்புகளை கிளிக் செய்ய வேண்டாம். "
                "அந்த முகவரியை நமது URL Checker பக்கத்தில் ஒட்டிப் பரிசோதிக்கவும்."
            )
        return (
            "Do not click suspicious links. Paste the link into the URL Checker page "
            "so KAVAL AI can inspect it safely without opening it."
        )

    if any(w in lower for w in ("autopay", "trial", "subscription", "பணம்", "சந்தா")):
        if is_tamil:
            return (
                "இலவச சோதனை காலம் முடியும் முன் உங்கள் செயலி அல்லது UPI AutoPay அமைப்புகளில் சரிபார்க்கவும். "
                "AutoPay Protection பக்கத்தில் விவரங்களை சேர்த்து எச்சரிக்கை பெறலாம்."
            )
        return (
            "Check your app store or UPI AutoPay settings before any free trial ends. "
            "You can track it in the AutoPay Protection page to get renewal reminders."
        )

    if is_tamil:
        return (
            "நான் KAVAL AI, உங்கள் டிஜிட்டல் பாதுகாப்பு உதவியாளர். "
            "இப்போது ஆஃப்லைன் வழிகாட்டுதல் முறையில் இயங்குகிறேன். "
            "செய்திகளை Scam Detector-இலும், இணைப்புகளை URL Checker-இலும் பாதுகாப்பாக சரிபார்க்கலாம்."
        )
    return (
        "I am KAVAL AI, your digital safety guide (currently in offline guidance mode because "
        "no Gemini API key is set). You can check suspicious messages in Scam Detector, "
        "inspect links in URL Checker, and track renewals in AutoPay Protection."
    )


def transcribe_audio_bytes(
    audio_bytes: bytes, language: str = "English"
) -> tuple[str | None, str | None]:
    """Transcribe WAV audio bytes using SpeechRecognition Google Web Speech API."""
    locale = SUPPORTED_LANGUAGES.get(language, SUPPORTED_LANGUAGES["English"])[
        "stt_locale"
    ]
    try:
        import speech_recognition as sr  # type: ignore[import-not-found]

        recognizer = sr.Recognizer()
        with sr.AudioFile(io.BytesIO(audio_bytes)) as source:
            audio_data = recognizer.record(source)
        transcript = recognizer.recognize_google(audio_data, language=locale)
        return transcript.strip(), None
    except ImportError:
        return (
            None,
            "SpeechRecognition library is not installed. Please type your message instead.",
        )
    except Exception as exc:  # noqa: BLE001
        exc_name = type(exc).__name__
        logger.warning("STT failed (%s)", exc_name)
        if exc_name == "UnknownValueError":
            return (
                None,
                "No speech detected. Please speak clearly and try recording again.",
            )
        if exc_name == "RequestError":
            return (
                None,
                "Could not reach the speech recognition service right now. Check your internet connection.",
            )
        return (
            None,
            "Could not read the audio recording. Please try again or type your message.",
        )


def synthesize_speech_bytes(
    text: str, language: str = "English"
) -> tuple[bytes | None, str | None]:
    """Convert reply text to MP3 bytes using gTTS."""
    tts_lang = SUPPORTED_LANGUAGES.get(language, SUPPORTED_LANGUAGES["English"])[
        "tts_lang"
    ]
    try:
        from gtts import gTTS  # type: ignore[import-not-found]

        buffer = io.BytesIO()
        tts = gTTS(text=text, lang=tts_lang, slow=False)
        tts.write_to_fp(buffer)
        buffer.seek(0)
        return buffer.read(), None
    except ImportError:
        return None, "gTTS library is not installed."
    except Exception as exc:  # noqa: BLE001
        logger.warning("gTTS failed (%s)", type(exc).__name__)
        return None, "Audio playback could not be generated right now."


def get_assistant_reply(user_message: str, language: str) -> str:
    """Generate a bilingual safety reply using Gemini or local fallback."""
    if is_gemini_available():
        prompt = (
            f"Reply in {language}. Remember: keep it calm, simple, and short. "
            f"User question: {user_message}"
        )
        reply, err = generate_text(prompt, system_instruction=VOICE_SYSTEM_PROMPT)
        if reply and not err:
            return reply
    return _local_safety_reply(user_message, language)


def _handle_send_message(text: str, language: str, audio_used: bool = False) -> None:
    """Run privacy check, save user message, generate reply, and save assistant reply."""
    privacy = scan_sensitive_data(text)
    if privacy.has_sensitive_data:
        st.error(privacy.warning_message)
        st.caption(f"Redacted version: `{privacy.redacted_text}`")
        return

    add_chat_message("user", language, text, audio_used=audio_used)
    with st.spinner("KAVAL AI is thinking..."):
        reply = get_assistant_reply(text, language)
    add_chat_message("assistant", language, reply, audio_used=False)
    st.rerun()


def render_voice_assistant() -> None:
    """Render the Streamlit UI for the bilingual AI Voice Assistant."""
    st.subheader("🎙️ AI Voice Assistant")
    st.write(
        "Ask digital safety questions by typing or speaking in **English** or **Tamil**."
    )

    if not is_gemini_available():
        st.info("Running in **offline safety guidance mode** (no Gemini API key set).")

    language = st.radio(
        "Reply language",
        list(SUPPORTED_LANGUAGES.keys()),
        horizontal=True,
    )

    # Display chat history
    history: list[dict[str, Any]] = get_chat_history(limit=40)
    if not history:
        st.caption(
            "Start a conversation below. Example: 'Someone called asking for my OTP. What should I do?'"
        )

    for msg in history:
        role = msg["role"]
        with st.chat_message(role):
            css_class = "kaval-tamil" if msg.get("language") == "Tamil" else ""
            st.markdown(
                f'<div class="{css_class}">{msg["message"]}</div>',
                unsafe_allow_html=True,
            )
            if role == "assistant":
                if st.button("🔊 Listen", key=f"tts_{msg['id']}"):
                    audio_bytes, err = synthesize_speech_bytes(
                        msg["message"], msg.get("language", language)
                    )
                    if err or not audio_bytes:
                        st.warning(err or "Could not generate audio.")
                    else:
                        st.audio(audio_bytes, format="audio/mp3")

    st.divider()

    # Optional voice input using st.audio_input (Streamlit >= 1.39)
    if hasattr(st, "audio_input"):
        with st.expander("🎤 Speak your question (Voice Input)", expanded=False):
            audio_file = st.audio_input(f"Record in {language}")
            if audio_file is not None:
                if st.button("Transcribe audio", use_container_width=True):
                    transcript, err = transcribe_audio_bytes(
                        audio_file.getvalue(), language=language
                    )
                    if err or not transcript:
                        st.warning(err or "No speech detected. Please try again.")
                    else:
                        st.session_state["kaval_pending_transcript"] = transcript

            pending = st.session_state.get("kaval_pending_transcript")
            if pending:
                edited = st.text_input(
                    "Confirm transcript before sending", value=pending
                )
                c1, c2 = st.columns(2)
                with c1:
                    if st.button(
                        "Send transcript", type="primary", use_container_width=True
                    ):
                        st.session_state.pop("kaval_pending_transcript", None)
                        _handle_send_message(edited, language, audio_used=True)
                with c2:
                    if st.button("Discard", use_container_width=True):
                        st.session_state.pop("kaval_pending_transcript", None)
                        st.rerun()

    # Typed chat input
    typed_msg = st.chat_input(
        "Type a safety question in English or Tamil..."
        if language == "English"
        else "உங்கள் கேள்வியை தமிழ் அல்லது ஆங்கிலத்தில் தட்டச்சு செய்யவும்..."
    )
    if typed_msg and typed_msg.strip():
        _handle_send_message(typed_msg.strip(), language, audio_used=False)
