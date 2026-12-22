# jinja2-ssti-poc

Educational proof-of-concept showing a common, real-world Jinja2 anti-pattern —
building a template **string** from untrusted input instead of passing that
input as render **context** — and how it leads to Server-Side Template
Injection (SSTI), secret disclosure, and ultimately remote code execution
(RCE). It also includes a safe control for each vulnerable endpoint, and an
open-redirect PoC/control pair covering the same "validate untrusted input"
lesson from a different angle.

> **This is not a vulnerability in Flask, FastAPI, Starlette, Jinja2,
> Werkzeug, or itsdangerous.** All were at current/patched versions with zero
> known advisories when this was written. The bug is entirely in the
> *application code* — specifically, `render_template_string(static_text +
> user_input)` (Flask) or `Environment.from_string(static_text +
> user_input)` (any Jinja2 user, including FastAPI/Starlette apps). Swapping
> frameworks does not fix it; only passing user input as render context
> against a fixed template does. See [FINDINGS.md](FINDINGS.md) for the full
> write-up, root causes, and remediation.

## What's here

| File | What it does |
|---|---|
| [`flask_poc.py`](flask_poc.py) | Flask app with `/greet-unsafe` (vulnerable), `/greet-safe` (control), `/redirect-unsafe` (open redirect), `/redirect-safe` (control). Run standalone for an in-process check, or `--serve` for a real local HTTP server. |
| [`fastapi_poc.py`](fastapi_poc.py) | Same four endpoints and checks, reimplemented on FastAPI/Starlette with a plain `jinja2.Environment`, to show the bug is framework-agnostic. |
| [`request_flask_poc.py`](request_flask_poc.py) | A small `requests`-based client that hits a running `flask_poc.py --serve` instance from the outside, the way a real attacker's HTTP client would. |
| [`FINDINGS.md`](FINDINGS.md) | Full report: reproduction steps, actual output, root cause, impact, and remediation for every check, for both Flask and FastAPI. |
| [`box/`](box/) | A small single-vulnerability practice target ("Greeting Card Co.") with a flag to capture via SSTI — same bug, framed as a tiny CTF-style challenge instead of a `/greet-unsafe` demo. See [`box/README.md`](box/README.md) for the brief and [`box/SOLUTION.md`](box/SOLUTION.md) for the walkthrough. |

## Running it

Requires Python 3.10+ and:

```
pip install flask fastapi uvicorn jinja2 requests
```

**In-process (no server needed), either framework:**

```
python flask_poc.py
python fastapi_poc.py
```

Each prints `REPRODUCED` / `not reproduced` / `ERROR` for every check, with
the actual request/response detail.

**Against a real local HTTP server:**

```
python flask_poc.py --serve      # binds 127.0.0.1:5055
python fastapi_poc.py --serve    # binds 127.0.0.1:5056
```

then, in another terminal:

```
curl -G "http://127.0.0.1:5055/greet-unsafe" --data-urlencode "name={{config.SECRET_KEY}}"

curl -G "http://127.0.0.1:5055/greet-unsafe" \
  --data-urlencode "name={{ self.__init__.__globals__.__builtins__.__import__('os').popen('whoami').read() }}"
```

(swap the port for 5056 to hit the FastAPI version — use `config.get('SECRET_KEY')`
there instead of `config.SECRET_KEY`), or run `python request_flask_poc.py`
against the Flask server.

Both servers bind to `127.0.0.1` only and are meant to be run and discarded
locally — don't expose them on a network.

## The lesson, in short

```python
# Vulnerable: user input becomes part of the TEMPLATE SOURCE.
# Jinja2 evaluates {{ ... }} in it as code.
render_template_string("Hello, " + name + "!")

# Safe: the template is fixed; user input is only ever template DATA.
# Jinja2 autoescapes it.
render_template_string("Hello, {{ name }}!", name=name)
```

This applies identically wherever Jinja2 is used to render a string built
from user input — Flask's `render_template_string`, a raw
`jinja2.Environment.from_string`, or any other wrapper around it.

## License

MIT — see [LICENSE](LICENSE).
