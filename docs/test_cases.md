# KAVAL AI — Manual Test Cases

Use this checklist to verify KAVAL AI end to end before submitting or presenting your project.

| ID | Feature | Input / Action | Expected Output | Status |
|---|---|---|---|---|
| TC-01 | Scam Detector | `"Your account will be blocked in 24 hrs. Share OTP to verify."` | High risk badge, urgency & OTP request flagged, assessment disclaimer shown | PASS (automated: High, 73/100) |
| TC-02 | Scam Detector | `"Your parcel is out for delivery today."` | Low risk badge, no major scam indicators flagged | PASS (automated: Low, 0/100) |
| TC-03 | URL Checker | `http://192.168.1.5/login` | Medium or High risk, raw IP address flagged, never opens URL | PASS (automated: Medium, 58/100) |
| TC-04 | URL Checker | `https://paypal-secure-login.xyz` | High risk, brand lookalike (`paypal`) and suspicious TLD (`.xyz`) flagged | PASS (automated: High, 72/100) |
| TC-05 | Privacy Guard | User enters a 16-digit card number (`4532 1111 2222 3333`) | Input blocked, warning displayed, value redacted before saving or AI call | PASS (automated: `[REDACTED-CARD]`) |
| TC-06 | AutoPay Protection | Yearly ₹999 subscription, trial ends in 2 days | Yearly cost ₹999.00 calculated and High trial alert displayed | PASS (automated: ₹999.0, alert shown) |
| TC-07 | App Permissions | App `"Bright Flashlight"` requesting `Contacts` and `Microphone` | Medium or High risk, mismatch explained clearly | PASS (automated: High, 86/100) |
| TC-08 | Voice Assistant | Record a short Tamil question via microphone | Tamil transcript displayed for user confirmation before sending | MANUAL (requires real microphone + internet) |
| TC-09 | Voice Assistant | Submit a silent audio recording | Friendly `"No speech detected"` message shown without crashing | MANUAL (requires real microphone input) |
| TC-10 | Language Switching | Switch reply language to Tamil and send a question | Assistant replies in Tamil script with readable `Noto Sans Tamil` font | PASS (automated text fallback in Tamil; font rendering check optional) |
| TC-11 | Security Dashboard | Perform 5 scans across message/URL/permission pages | Metrics, bar/line charts, and filterable history table update accurately | PASS (automated: 5 scans, 2 high risk) |
| TC-12 | Offline / Degraded Mode | Run without API keys in `.env` | App starts cleanly, shows degraded-mode notice, uses local rules | PASS (automated: API status all False, smoke test HTTP 200) |
| TC-13 | Privacy Consent Gate | Click **Decline** on the first-launch privacy notice | Analysis features stay locked until user clicks **I understand and accept** | PASS (automated consent flag logic) |
| TC-14 | Clear All Data | In Settings & Privacy, check confirm box and click **Clear all data** | All SQLite tables emptied and privacy consent reset | PASS (automated: tables & consent cleared) |
| TC-15 | Mobile Layout | Open app in browser DevTools at `375px` viewport width | Columns stack vertically, cards remain readable, all buttons reachable | MANUAL (requires visual browser check at 375px) |
