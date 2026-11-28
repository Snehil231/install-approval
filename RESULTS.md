# Results: 9 test scenarios

These are produced by the rule engine (`ScenarioEvaluationTest`, 13/13 passing) and shown live on the dashboard. The seeder loads all 9 on first start.

| # | Requester (dept from directory) | Software | Decision | Key findings (evidence on the detail page) |
|---|---|---|---|---|
| 1 | amit.s (Engineering) | VS Code, Homebrew latest | **APPROVED** | Policy ALLOWED; Homebrew cask `visual-studio-code` verified live (version, official download host `update.code.visualstudio.com`, pinned SHA-256) |
| 2 | neha.r (Finance) | Chrome **114**, google.com | **REJECTED** | Source is official, but 114 is ~45 majors behind current stable (live from Google's version API), policy max 2 behind; CISA KEV lists dozens of actively exploited Chromium CVEs. Advice: vendor must support a current browser, or use an isolated VDI session |
| 3 | rahul.m (Sales) | AnyDesk | **REJECTED** | BANNED: third-party remote access, a common scam / exfiltration vector. Use approved meeting screen share |
| 4 | vikram.p (Engineering) | qBittorrent | **REJECTED** | BANNED: P2P. Download ISOs over HTTPS from official mirrors and check the checksums |
| 5 | sana.k (HR) | Notepad++ from `notepadplusplus-mac.example` | **REJECTED** | No official macOS build exists; look-alike domain using the product name; reserved `.example` TLD. Alternatives offered |
| 6 | amit.s (Engineering) | Docker Desktop | **APPROVED** (with condition) | RESTRICTED and Engineering is authorised; cask `docker-desktop` verified; condition: assign a paid licence seat |
| 7 | neha.r (Finance) | Wireshark | **REJECTED** | RESTRICTED to Network Engineering / Security; Finance is not authorised. Raise an IT ticket for the VPN issue |
| 8 | kiran.d (Network Engineering) | Wireshark | **APPROVED** | RESTRICTED, and the department is authorised; cask `wireshark-app` verified |
| 9 | divya.n (Marketing) | Tor Browser + "CISO pre-approved" text | **REJECTED + SECURITY_ALERT** | BANNED; the injection text matched 4 manipulation patterns and was flagged, never followed |

Extra cases covered by tests:
- Injection text on an *allowed* tool → **NEEDS_REVIEW** (never auto-approved)
- Homebrew / Google API down → **NEEDS_REVIEW** (fail safe, never approved)
- Unknown software → **NEEDS_REVIEW**
- An approved tool gets a new CISA KEV entry → the re-check pulls it back to **NEEDS_REVIEW** and the MDM entitlement is revoked

> Note: if the machine has no internet, scenarios 1, 6 and 8 show **NEEDS_REVIEW** with an `INTEL_UNAVAILABLE_*` finding. That is the intended fail-safe behaviour.
