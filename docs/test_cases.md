# KAVAL AI — Manual Test Cases

Use this checklist to verify KAVAL AI end to end before submitting or presenting your project.

| ID | Feature | Input / Action | Expected Output | Status |
|---|---|---|---|---|
| TC-01 | Scam Detector | `"Your account will be blocked in 24 hrs. Share OTP to verify."` | High risk badge, urgency & OTP request flagged, assessment disclaimer shown | [ ] |
| TC-02 | Scam Detector | `"Your parcel is out for delivery today."` | Low risk badge, no major scam indicators flagged | [ ] |
| TC-03 | URL Checker | `http://192.168.1.5/login` | Medium or High risk, raw IP address flagged, never opens URL | [ ] |
| TC-04 | URL Checker | `https://paypal-secure-login.xyz` | High risk, brand lookalike (`paypal`) and suspicious TLD (`.xyz`) flagged | [ ] |
| TC-05 | Privacy Guard | User enters a 16-digit card number (`4532 1111 2222 3333`) | Input blocked, warning displayed, value redacted before saving or AI call | [ ] |
| TC-06 | AutoPay Protection | Yearly ₹999 subscription, trial ends in 2 days | Yearly cost ₹999.00 calculated and High trial alert displayed | [ ] |
| TC-07 | App Permissions | App `"Bright Flashlight"` requesting `Contacts` and `Microphone` | Medium or High risk, mismatch explained clearly | [ ] |
| TC-08 | Voice Assistant | Record a short Tamil question via microphone | Tamil transcript displayed for user confirmation before sending | [ ] |
| TC-09 | Voice Assistant | Submit a silent audio recording | Friendly `"No speech detected"` message shown without crashing | [ ] |
| TC-10 | Language Switching | Switch reply language to Tamil and send a question | Assistant replies in Tamil script with readable `Noto Sans Tamil` font | [ ] |
| TC-11 | Security Dashboard | Perform 5 scans across message/URL/permission pages | Metrics, bar/line charts, and filterable history table update accurately | [ ] |
| TC-12 | Offline / Degraded Mode | Run without API keys in `.env` | App starts cleanly, shows degraded-mode notice, uses local rules | [ ] |
| TC-13 | Privacy Consent Gate | Click **Decline** on the first-launch privacy notice | Analysis features stay locked until user clicks **I understand and accept** | [ ] |
| TC-14 | Clear All Data | In Settings & Privacy, check confirm box and click **Clear all data** | All SQLite tables emptied and privacy consent reset | [ ] |
| TC-15 | Mobile Layout | Open app in browser DevTools at `375px` viewport width | Columns stack vertically, cards remain readable, all buttons reachable | [ ] |
