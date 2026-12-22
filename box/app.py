"""
"Greeting Card Co." — a tiny single-vuln practice box.

A toy web app that lets you preview a personalized greeting card. It has
exactly one bug: the `/card` endpoint builds its Jinja2 template by
concatenating the `to` query parameter into the template SOURCE before
rendering it, instead of passing it as render context. That's the same
anti-pattern as ../flask_poc.py and ../fastapi_poc.py, just wrapped in a
tiny bit of "find it yourself" framing instead of being labeled
/greet-unsafe.

Goal: get the contents of flag.txt, which is NOT reachable over HTTP by any
normal route — there's no /flag.txt endpoint, no static file serving of it,
nothing. The only way to read it is to make the app do it for you.

Run it:
    pip install -r ../requirements.txt
    python app.py
Then play against http://127.0.0.1:5057/ — see README.md in this folder for
the brief, and SOLUTION.md if you want the walkthrough / to check your work.

Everything here binds to 127.0.0.1 only and the flag is regenerated at every
startup (see flag.txt, created fresh next to this file and git-ignored) —
nothing sensitive persists between runs, and nothing leaves localhost.
"""
import secrets
from pathlib import Path

from flask import Flask, request, render_template_string

app = Flask(__name__)

FLAG_PATH = Path(__file__).parent / "flag.txt"
FLAG = "FLAG{" + secrets.token_hex(16) + "}"
FLAG_PATH.write_text(FLAG + "\n")

CARD_TEMPLATES = {
    "classic": "A card for you, {name}! Wishing you all the best.",
    "birthday": "Happy Birthday, {name}!! Hope your day is a great one.",
    "thanks": "Thank you so much, {name} -- it really means a lot.",
}


@app.get("/")
def index():
    return """
    <h1>Greeting Card Co.</h1>
    <p>Preview a card before you send it. Try:
       <code>/card?to=Alex</code> or
       <code>/card?to=Alex&amp;style=birthday</code></p>
    <p>Styles: classic, birthday, thanks</p>
    """


@app.get("/card")
def card():
    to = request.args.get("to", "Friend")
    style = request.args.get("style", "classic")
    template_source = CARD_TEMPLATES.get(style, CARD_TEMPLATES["classic"]).replace("{name}", to)
    return render_template_string(template_source)


if __name__ == "__main__":
    print("Greeting Card Co. running on http://127.0.0.1:5057/")
    app.run(host="127.0.0.1", port=5057, debug=False, use_reloader=False)
