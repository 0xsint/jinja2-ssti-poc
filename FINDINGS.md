# Security PoC Report: Flask/Jinja2 SSTI & Open Redirect

**Target:** local PoC app `flask_poc.py` (Flask 3.1.3), exercised via `flask_poc.py`
(in-process test client) and `request_flask_poc.py` (live HTTP, `python flask_poc.py --serve`
on `127.0.0.1:5055`).
**Scope:** code the user wrote and runs locally for their own testing/education. No third
party or production system was touched.
**Date:** 2026-12-22

## Summary

The app has two intentionally vulnerable endpoints and two "fixed" controls, used to
demonstrate a real-world anti-pattern: building a Jinja2 template **string** from
untrusted input (`render_template_string("Hello, " + name + "!")`) instead of passing
input as render **context** (`render_template_string("Hello, {{ name }}!", name=name)`).
This is a classic Server-Side Template Injection (SSTI) pattern, not a vulnerability in
Flask, Werkzeug, Jinja2, itsdangerous, or MarkupSafe themselves (all at their
latest/patched versions with no advisories at time of test).

| # | Check | Endpoint | Result |
|---|-------|----------|--------|
| 1 | SSTI → `SECRET_KEY` disclosure | `/greet-unsafe` | **REPRODUCED** |
| 2 | SSTI → arbitrary command execution (RCE) | `/greet-unsafe` | **REPRODUCED** (with a corrected payload — see note below) |
| 3 | Safe control resists SSTI | `/greet-safe` | Not reproduced (safe, as expected) |
| 4 | Open redirect, unvalidated `?next=` | `/redirect-unsafe` | **REPRODUCED** |
| 5 | Safe control resists open redirect | `/redirect-safe` | Not reproduced (safe, as expected) |

## Detailed Findings

### 1. SSTI → Flask `SECRET_KEY` disclosure (Confirmed)
- **Endpoint:** `GET /greet-unsafe?name={{config.SECRET_KEY}}`
- **Root cause:** `greet_unsafe()` concatenates the raw `name` query parameter directly
  into the Jinja2 template source before rendering, so attacker-controlled `{{ ... }}`
  expressions are evaluated by Jinja2 as code, not displayed as text.
- **Observed:** `200 Hello, DUMMY-FLASK-SECRET-KEY-FOR-POC-ONLY!` — the app's
  `SECRET_KEY` was returned in the response body.
- **Impact:** `SECRET_KEY` is used by Flask to sign session cookies and other
  `itsdangerous` tokens. Leaking it lets an attacker forge valid session cookies
  (privilege escalation / auth bypass) and decrypt/tamper with anything else signed
  with it.

### 2. SSTI → Remote Code Execution (Confirmed, with a correction)
- **Endpoint:** `GET /greet-unsafe?name=<SSTI payload>`
- **Classic Jinja2 sandbox-escape payload**, walking the object graph from `self`
  to reach `__builtins__` and call `os.popen(...)`:
  ```
  {{ self.__init__.__globals__.__builtins__.__import__('os').popen('whoami').read() }}
  ```
- **Observed:** `200 Hello, desktop-fr3q20u\admin` — the command executed with the
  privileges of the Flask process and its output was reflected in the HTTP response.
  This confirms full, unauthenticated remote code execution via this endpoint.
- **Correction to the existing PoC scripts:** the `calc.exe`-launching payload baked
  into both `flask_poc.py` (lines 107–109, 156–157) and `request_flask_poc.py`
  (lines 23–24) does **not** fire — but not because the target is safe. It's a bug in
  the PoC's own Python source: `'C:\Windows\System32\calc.exe'` is written inside a
  Python string literal with single backslashes. Python's string parser treats `\W`
  and `\S` as (currently tolerated, but still consumed as) escape sequences before the
  string ever reaches Jinja2 — the `SyntaxWarning: invalid escape sequence '\W'`
  printed when either script runs is the tell. The resulting `os.popen(...)` call
  therefore doesn't run the command the author intended, and both views return an
  empty-string substitution (`Hello, !`), which looks like "not vulnerable" but isn't.
  **Fix for the PoC:** use a raw string (`r'C:\Windows\System32\calc.exe'`) or forward
  slashes, or better, keep the author's own suggested approach in the `flask_poc.py`
  docstring/`ssti_leads_to_arbitrary_code_execution()` check — write a marker file via
  `os.popen(...)` and read it back — which sidesteps both the backslash-escaping trap
  and the "no GUI session to show calc.exe in" problem for a background process. I
  verified RCE directly with a corrected, non-destructive payload (`whoami`, shown
  above) run against the live server; it is unambiguous proof of code execution,
  independent of the pre-existing script bug.

### 3. Control: `/greet-safe` is not vulnerable (as intended)
- `GET /greet-safe?name={{7*7}}` → `200 Hello, {{7*7}}!` — Jinja2 autoescaping treated
  the payload as literal text because `name` was passed as render context, not
  concatenated into the template source. This is the correct pattern and demonstrates
  the fix for finding #1/#2.

### 4. Open redirect via unvalidated `next` parameter (Confirmed)
- **Endpoint:** `GET /redirect-unsafe?next=http://evil.test/phish`
- **Root cause:** `redirect_unsafe()` passes the raw `next` parameter straight to
  Flask's `redirect()` with no validation that it stays on the same origin.
- **Observed:** `302` response with `Location: http://evil.test/phish`.
- **Impact:** classic open-redirect, useful for phishing (a link to the trusted
  domain that silently bounces the victim to an attacker-controlled page) and for
  bypassing redirect allow-lists in OAuth/SSO-style flows if this pattern were reused
  there.

### 5. Control: `/redirect-safe` is not vulnerable (as intended)
- Same payload against `/redirect-safe` → `302 Location: /` — the view parses `next`
  with `urlparse` and rejects anything carrying a `netloc` or `scheme`, falling back to
  `/`. This is the correct mitigation pattern (validate against an allow-list or require
  a relative path).

## Remediation (for real applications using this pattern)

1. **Never build a Jinja2 template string by concatenating user input.** Always use a
   fixed template with user data passed as context: `render_template_string("Hello,
   {{ name }}!", name=name)`, or better, `render_template()` with a template file.
2. If a sandboxed template environment is genuinely required for user-supplied
   templates, use Jinja2's `SandboxedEnvironment` — but treat it as defense-in-depth,
   not a guarantee (there are known sandbox-escape techniques).
3. Rotate `SECRET_KEY` and treat it as a high-value secret (env var / secrets
   manager, never hard-coded) since its disclosure compromises session integrity
   application-wide.
4. For redirects, validate `next`/return-to parameters against an allow-list of paths
   or same-origin checks (as `redirect_safe()` already does here) before calling
   `redirect()`.

## FastAPI: same bug class reproduces (Confirmed)

The SSTI pattern is not Flask-specific — it's inherent to building a Jinja2
template **string** from untrusted input, regardless of which web framework
hands that string to Jinja2. `fastapi_poc.py` mirrors `flask_poc.py`'s structure
(same endpoints, same checks, same `--serve` mode on port 5056) using a plain
`jinja2.Environment` directly — the same engine `fastapi.templating.Jinja2Templates`
wraps — so no extra template-file plumbing was needed to prove the point.

Results, both in-process (`TestClient`) and over real HTTP
(`python fastapi_poc.py --serve`):

| # | Check | Endpoint | Result |
|---|-------|----------|--------|
| 1 | SSTI → secret-config disclosure | `/greet-unsafe` | **REPRODUCED** |
| 2 | SSTI → arbitrary command execution (RCE) | `/greet-unsafe` | **REPRODUCED** |
| 3 | Safe control resists SSTI | `/greet-safe` | Not reproduced (safe, as expected) |
| 4 | Open redirect, unvalidated `next` | `/redirect-unsafe` | **REPRODUCED** |
| 5 | Safe control resists open redirect | `/redirect-safe` | Not reproduced (safe, as expected) |

```
curl -G "http://127.0.0.1:5056/greet-unsafe" --data-urlencode "name={{config.get('SECRET_KEY')}}"
-> Hello, DUMMY-FASTAPI-SECRET-KEY-FOR-POC-ONLY!

curl -G "http://127.0.0.1:5056/greet-unsafe" \
  --data-urlencode "name={{ self.__init__.__globals__.__builtins__.__import__('os').popen('whoami').read() }}"
-> Hello, Admin
```

A couple of FastAPI-specific notes picked up while building this:

- **FastAPI has no built-in `SECRET_KEY`** the way Flask does (that's a
  Flask/Werkzeug session-signing concept), so the PoC stands up an equivalent
  `app.state.config["SECRET_KEY"]` to exercise the same class of leak — the
  lesson (don't build template strings from user input) is identical either
  way.
- **No need to inject `self` as context** — unlike the leaked-`SECRET_KEY`
  payload (which needs `config` passed in explicitly), every Jinja2 template
  already has an implicit `self` (a `TemplateReference`) in scope. That's
  exactly what the classic `{{ self.__init__.__globals__... }}` payload walks
  from, with zero help from the application. An early version of this PoC
  tried to pass `self=request` into `render()` as well, which collided with
  `Template.render()`'s own `self` parameter (`TypeError: Template.render()
  got multiple values for argument 'self'`) — removing it fixed the error and
  is also more representative of the real-world bug, since no real app would
  deliberately hand a `self` context value to `render()`.
- By default, returning a plain `str` from a FastAPI route gets JSON-encoded
  (wrapped in quotes) rather than served as raw HTML, so the PoC wraps
  responses in `HTMLResponse` to match Flask's output and keep payload
  evaluation visible in plain text.

**Conclusion:** the vulnerability is in the *application pattern*
(`Template.from_string(static_text + user_input)` / Flask's
`render_template_string(static_text + user_input)`), not in any particular
framework. Any Python web framework that lets you render Jinja2 — Flask,
FastAPI/Starlette, Django (if misused similarly), or a bare script — reproduces
it identically once that pattern is present. Swapping Flask for FastAPI is not
a mitigation on its own.

## Notes on test method

- Findings #1, #3, #4, #5 were reproduced two ways: in-process via Flask's test
  client (`flask_poc.py`) and over real HTTP against `python flask_poc.py --serve`
  on `127.0.0.1:5055` (`request_flask_poc.py`), with identical results.
- Finding #2 (RCE) was confirmed over real HTTP with a corrected payload
  (`os.popen('whoami').read()`); the server used was started and stopped by this
  session and never exposed beyond localhost.
- No destructive actions were taken; `whoami` was used in place of the repo's
  `calc.exe` payload specifically because it's non-interactive and leaves no
  artifacts.
- The FastAPI results above were likewise reproduced two ways (in-process
  `TestClient` and real HTTP against `python fastapi_poc.py --serve` on
  `127.0.0.1:5056`), with the server started and stopped by this session and
  never exposed beyond localhost.
