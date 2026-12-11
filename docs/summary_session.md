| Test | Requirement | Description | Verdict | Note |
|---|---|---|---|---|
| 19 | SR1 / SR2 / QAS1 | Session fixation: anonymous sid replaced and deleted on login | PASS | old != new: True; old sid -> 401; old sid deleted: True; new sid -> 200 |
| 20 | SR1 / SR2 / QAS1 | Attacker-chosen sid value is never adopted at login | PASS | issued sid differs: True; planted sid -> 401 |
| 21 | SR2 | Login sids are unique, 43-char URL-safe base64 (256 bits) | PASS | unique=True, lengths={43} (43 chars = 32 random bytes = 256 bits) |
| 22 | SR6 / QAS3 | Session expires after 30 min idle (fake clock, target's own code) | PASS | 29:59 idle -> 200, 30:00 idle -> 401 |
| 23 | SR7 / SR6 | Expired and logged-out sids are deleted from the sessions table | PASS | before=(1, 1), after=(0, 0) |
| 24 | SR8 / SR6 | Logout expires the cookie client-side and kills the sid server-side | PASS | Set-Cookie expires cookie: True; replay -> 401 |
| 25 | Task 2 (credential stuffing) | Login has no rate limit or lockout | FINDING | 50 failures, no 429/lockout, account still logs in (12 guesses/s) |
| 26 | Task 2 (user enumeration) | Login response time reveals whether a username exists | FINDING | 87 ms vs 2 ms (44.6x) |
| 27 | Task 2 (cookie flags) | Session cookie attributes | FINDING | {'httponly': True, 'samesite=strict': True, 'secure': False}; Secure is missing, so the sid would be sent over plain HTTP if deployed without TLS |
| 28 | Task 2 (stale sessions) | No absolute session lifetime: activity keeps a sid alive forever | FINDING | sid still valid after 7 days -> 200; a stolen sid kept warm by an attacker never expires |
| 29 | Task 2 (stale sessions) | Logout ends only one session; other sids for the user stay valid | FINDING | unlimited concurrent sessions; B -> 200 after A logged out |
| 30 | Task 2 (session store DoS) | Unauthenticated requests each create a stored session row | FINDING | 300 anonymous rows created with no login (322/s) |
| 31 | Task 2 (SQL injection) | SQL injection in login is blocked | PASS | all payloads -> [401, 401, 401, 401, 401] |
| 32 | Task 2 (input handling) | A JSON array body causes a 500 on login and item creation | FINDING | status codes (500, 500, 500) |
| 33 | Task 2 (CSRF) | Cross-site form posts cannot log in or create items | PASS | login -> 401, create -> 400 |
