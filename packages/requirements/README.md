# shrike-requirements

What the application should do, what could go wrong by design, and whether the tests covered it.

| Step | What it does |
| --- | --- |
| `brd.extract` | Reads requirements from a document given with `--brd` (PDF, DOCX, Markdown or text). Without one, it derives simple requirements from the project and marks them as inferred |
| `brd.trace` | Links each requirement to the test cases that ran: passed, failed, partial, blocked or not tested. It never assumes a pass. A supplied requirement that matches no file or endpoint is reported as possibly not implemented |
| `threat.model` | A STRIDE threat model from what discovery found, with threats a language model adds only when they refer to a real component |

Key files: `documents.py` and `pdf_text.py` read documents, `scope.py` leaves out what the document marks as out of scope, `requirements.py` turns text into requirements, `threats.py` holds the threat rules.

```bash
uv run pytest packages/requirements
uv run shrike scan PROJECT --brd requirements.pdf --only brd.extract --only threat.model
```

`pypdf` is used only by this package.
