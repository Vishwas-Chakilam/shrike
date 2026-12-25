---
name: flask-review
description: Flask specifics
agents: [verification, threat_modeling, functional]
frameworks: [Flask]
---
- Jinja escapes in templates with an HTML ending. `render_template_string` with user text inside the template itself lets that
  text run as template code; passing it as a variable does not.
- `Markup()` and the `safe` filter switch escaping off for that value.
- The session cookie is signed, not encrypted: users can read it. A guessable `SECRET_KEY` lets them forge it.
- Flask has no CSRF protection of its own. Look for Flask-WTF's `CSRFProtect` or a same-site rule before judging a form.
- The order of decorators matters: `@app.route` has to be outermost, or the check below it is not part of the registered view.
- `debug=True` offers an interactive console in the browser. It must never reach a shared server.
- `send_from_directory` guards against leaving its folder; `send_file` with a path from the request does not.
- `request.get_json()` answers 400 for malformed JSON and 415 for a wrong content type in current versions. `request.args["x"]`
  answers 400 when the key is missing.
