# AI_LOG

AI assistant used: Claude (to scaffold code and review security logic). I own and reviewed every decision rule.

## Key prompts
1. "Given these 9 scenarios, propose a deterministic rule engine design in Spring Boot where policy lives in JSON and every decision has evidence."
2. "Which free, public, current data sources can verify a macOS app: package metadata, browser version currency, actively exploited CVEs?"
3. "Write the Homebrew / Chrome version / CISA KEV client with timeouts, so that a failure can never cause an approval."
4. "Write tests for all 9 scenarios plus fail-safe (APIs down), injection on an allowed tool, and a new CVE after approval."

## Where the AI was wrong, insecure or over-confident (and the fix)
1. **Wrong data source.** It first suggested `endoflife.date` for Chrome version support without checking. I replaced it with Google's official `versionhistory.googleapis.com` API and verified the response format.
2. **Out-of-date package names.** It assumed the Homebrew casks were `docker` and `wireshark`. Checking the live Homebrew API showed the current tokens are `docker-desktop` and `wireshark-app`. Wrong tokens would have produced 404s, which would have sent valid requests to review.
3. **Unsafe scoring.** The first design let a high risk score alone *reject*, and a low score *approve*. Two failed lookups could reject a legitimate tool, and the score was easier to game. I changed it so hard rules decide rejections and the score can only escalate to human review.
4. **Single point of failure.** The CISA KEV feed URL failed when tested (the site blocks some clients). I added CISA's official GitHub mirror as a fallback and made sure failures are never cached.
5. **Spring wiring bug.** It put the JPA repositories as nested interfaces in one file. Spring Data doesn't scan nested repositories by default, so the app would not have started. I split them into separate files.
6. **Re-check revoked approvals during an outage.** In a live test, Homebrew's API timed out while re-checking, and the first version pulled every approved tool back to review and revoked its access, as if the outage were a new threat. I changed it so a re-check with missing data keeps the approval, logs `RECHECK_INCOMPLETE` and retries on the next run. Only *new real findings* (new KEV entry, deprecated cask) revoke. New requests still fail safe to NEEDS_REVIEW.