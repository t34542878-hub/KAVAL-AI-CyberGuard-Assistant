# KAVAL AI – Manual Test Cases

| ID | Feature | Input | Expected Result | Status |
|---|---|---|---|---|
| TC-01 | Scam Detector | "Your account will be blocked in 24 hrs. Share OTP to verify." | High risk, OTP request flagged, OTP not stored | Pending |
| TC-02 | Scam Detector | "Your parcel is out for delivery today." | Low risk | Pending |
| TC-03 | URL Checker | `http://192.168.1.5/login` | High or Medium risk, IP address flagged | Pending |
| TC-04 | URL Checker | `https://paypal-secure-login.xyz` | High risk, brand lookalike and suspicious TLD flagged | Pending |
| TC-05 | Privacy | User types a 16-digit card number | Input blocked, warning shown, value redacted | Pending |
| TC-06 | AutoPay | Yearly ₹999, trial ends in 2 days | Trial alert shown | Pending |
| TC-07 | Permissions | Flashlight app requests contacts and microphone | Medium or High risk, mismatch explained | Pending |
| TC-08 | Voice | Tamil speech input | Transcript shown in Tamil for confirmation | Pending |
| TC-09 | Voice | Silent recording | Friendly "no speech detected" message | Pending |
| TC-10 | Language | Switch to Tamil and ask a question | Reply in Tamil | Pending |
| TC-11 | Dashboard | After 5 scans | Metrics and history update correctly | Pending |
| TC-12 | Offline mode | No API keys set | App runs, shows degraded-mode notice, uses local rules | Pending |
| TC-13 | Consent | Deny privacy notice | Analysis features stay locked | Pending |
| TC-14 | Clear data | Click clear data, then confirm `DELETE` | All tables emptied, consent reset | Pending |
| TC-15 | Mobile layout | Open on a 375px-wide viewport | Layout stacks, all buttons reachable | Pending |
