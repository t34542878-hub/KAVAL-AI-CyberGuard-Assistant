# KAVAL AI — CyberGuard AI

**Tagline:** *Think Before You Click. Stay Safe Online.*

KAVAL AI is a beginner-friendly, bilingual (**English** and **Tamil**) personal digital safety assistant built with Python, Streamlit, SQLite, and optional Google Gemini / Safe Browsing / VirusTotal integrations.

> **Disclaimer:** KAVAL AI provides risk assessments and calm educational guidance. It is **not** a guarantee of safety and never reads your SMS, emails, contacts, or accounts.

---

## Core Features

1. **Security Dashboard** — Total scans, high-risk count, weekly activity, risk-level bar chart, scans-over-time chart, filterable history, upcoming AutoPay reminders, and a daily rotating safety tip.
2. **AI Voice Assistant** — Bilingual English/Tamil chat with optional browser voice input (`SpeechRecognition`) and **"🔊 Listen"** audio replies (`gTTS`).
3. **Scam Detector** — Local rule engine (urgency, prize/refund bait, OTP/PIN/KYC requests, impersonation, mixed-script tricks, embedded URL analysis) plus optional Gemini JSON reasoning.
4. **URL Checker** — Inspects link strings locally (IP address, shortener, `@` trick, excessive hyphens/subdomains, suspicious TLDs, missing HTTPS, brand typo-squatting, punycode) plus optional Safe Browsing v4 & VirusTotal checks. Never visits the URL.
5. **AutoPay Protection** — Tracks subscriptions, calculates true yearly cost, flags trials ending within 3 days and renewals within 7 days, and explains pasted billing terms.
6. **App Permission Checker** — Explains camera, microphone, location, contacts, storage, SMS, and notification permissions, flags utility mismatches, and stores assessments locally.

---

## Prerequisites

- **Python 3.10+**
- Microphone (optional, for Voice Input)
- Internet connection (optional, needed for Gemini, Safe Browsing, VirusTotal, gTTS, and SpeechRecognition)
- API keys (all **optional** — the app runs in degraded local-rule mode without them)

---

## Quick Start (Under 15 Minutes)

```bash
# 1. Navigate into the project folder
cd kaval_ai

# 2. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate        # On Windows: .venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Copy the example environment file (optional API keys)
cp .env.example .env

# 5. (Optional) Seed sample demo data for presentations
python seed_demo_data.py

# 6. Run KAVAL AI
streamlit run app.py
```

### Run Automated Tests

```bash
pytest -v
```

---

## Getting Optional API Keys

Edit `.env` and replace the placeholder values:

1. **Google Gemini API (`GEMINI_API_KEY`)**: Generate a key in Google AI Studio (`https://aistudio.google.com/apikey`).
2. **Google Safe Browsing API v4 (`SAFE_BROWSING_API_KEY`)**: Enable Safe Browsing API in Google Cloud Console and create an API key.
3. **VirusTotal API (`VIRUSTOTAL_API_KEY`)**: Sign up at VirusTotal and copy your key from your profile API Key page.

Never commit `.env` to Git (it is already listed in `.gitignore`).

---

## Feature Walkthrough (Screenshot Placeholders)

- `Dashboard` — *(Add screenshot of dark navy/cyan dashboard metrics & charts)*
- `Scam Detector` — *(Add screenshot of a high-risk OTP scam result)*
- `URL Checker` — *(Add screenshot of `paypal-secure-login.xyz` analysis)*
- `AutoPay Protection` — *(Add screenshot of trial-ending alert card)*
- `Voice Assistant` — *(Add screenshot of Tamil & English chat with Listen button)*

---

## Troubleshooting

- **Missing API keys:** KAVAL AI automatically switches to local heuristic/rule mode and shows a clear notice in the sidebar and feature pages.
- **Microphone not working:** Ensure browser microphone permission is allowed, or type your question in the chat box instead.
- **Tamil TTS playback issues:** Confirm you have internet access because `gTTS` synthesizes speech online.
- **Resetting the app:** Open **Settings and Privacy**, check the confirmation box, and click **Clear all data**.

---

## Privacy & Limitations

- All user inputs pass through `core/privacy_guard.py` before reaching Gemini or SQLite. OTPs, UPI PINs, CVVs, card numbers, and passwords are blocked and redacted.
- Only redacted previews (up to 200 characters) are saved in `data/kaval.db`.
- First-launch consent is required before any analysis features unlock.

## Future Work (Out of Scope for V1.0)

- Browser extension for real-time link warnings
- Real-time push notifications for AutoPay renewals
- Multi-user authentication & cloud sync
- Read-only email inbox integration
- Native mobile app packaging
