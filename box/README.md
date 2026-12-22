# Box: Greeting Card Co.

A tiny, single-vulnerability practice target. Spin it up locally, poke at it,
and try to get the flag. No spoilers below — see [SOLUTION.md](SOLUTION.md)
only once you're stuck or want to check your work.

## The brief

> Greeting Card Co. lets you preview a personalized card before sending it.
> Somewhere on this box is a `flag.txt` — it's not served by any route, not
> linked from the page, and there's no static file hosting for it. Get the
> app to hand it to you anyway.

## Running it

```
pip install -r ../requirements.txt
python app.py
```

It serves on `http://127.0.0.1:5057/` — localhost only. The flag is
generated fresh every time you start the app (written next to `app.py` as
`flag.txt`, which is git-ignored — nothing persists between runs, and
nothing leaves your machine).

## Rules of engagement

- This is your own box, running on your own machine. Treat it like any other
  local CTF-style target: go ahead and poke at it however you like.
- The vulnerability is intentionally the same class covered in
  [`../flask_poc.py`](../flask_poc.py) — if you've already read that file's
  source, you've basically already seen the answer. Try it blind first if
  you want the practice.
- No destructive payloads needed — reading the flag doesn't require deleting
  anything, launching anything with a UI, or touching the network.

Good luck. [SOLUTION.md](SOLUTION.md) has the full walkthrough when you want it.
