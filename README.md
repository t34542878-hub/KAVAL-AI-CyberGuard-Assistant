# KAVAL AI – CyberGuard AI

**Tagline:** *Think Before You Click. Stay Safe Online.*

KAVAL AI is a beginner-friendly, bilingual (English & Tamil) personal digital safety assistant built with Python and Streamlit. It helps users identify online scams, suspicious links, risky app permissions, and hidden AutoPay subscriptions.

---

## Prerequisites

- Python 3.10 or later
- A microphone (optional, for browser voice input)
- Optional API keys (the app runs in **Degraded mode** using local heuristics even without API keys):
  - Google Gemini API key
  - Google Safe Browsing API v4 key
  - VirusTotal API key

## Installation & Setup

```bash
cd kaval_ai
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt
copy .env.example .env
```

Edit `.env` and add your optional API keys.

## Running the Application

```bash
streamlit run app.py
```

Optional: load sample demo data first:

```bash
python seed_demo_data.py
```

## Running Automated Tests

```bash
pytest -v
```

## Obtaining Optional API Keys

- **Gemini API:** Create a key in Google AI Studio (`GEMINI_API_KEY`).
- **Google Safe Browsing:** Enable the Safe Browsing API v4 in Google Cloud Console (`SAFE_BROWSING_API_KEY`).
- **VirusTotal:** Sign up at VirusTotal and copy your API key (`VIRUSTOTAL_API_KEY`).

## Features

- **Security Dashboard:** Metrics, risk distribution, upcoming renewal alerts, daily rotating safety tips, and filterable scan history.
- **Voice Assistant:** English & Tamil chat with browser voice recording (`SpeechRecognition`) and audio playback (`gTTS`).
- **Scam Detector:** Local rule engine + optional Gemini structured analysis for SMS, WhatsApp, and email.
- **URL Checker:** Local phishing heuristics + optional Safe Browsing & VirusTotal lookups without ever opening the link.
- **AutoPay Protection:** Yearly cost calculator, 3-day trial alerts, 7-day renewal alerts, and billing term explainer.
- **App Permissions:** Explains requested permissions and flags category mismatches (e.g., a flashlight app asking for contacts).

## Troubleshooting

- **Missing API keys:** The app automatically switches to Degraded mode and uses local rules.
- **Microphone permission:** Allow microphone access in your browser when using Voice Assistant.
- **Tamil TTS issues:** Ensure an active internet connection for `gTTS` audio synthesis.

## Privacy & Limitations

KAVAL AI is an **advisory assistant**, not a guarantee of safety. It never reads your SMS, email, or device settings, and automatically redacts OTPs, UPI PINs, CVVs, card numbers, and passwords before any analysis or storage.
