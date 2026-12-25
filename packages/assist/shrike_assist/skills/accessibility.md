---
name: accessibility
description: Judging accessibility results and what tools cannot see
agents: [verification, browser]
app_types: [web]
---
- State who is stopped and at which task. "A screen reader user cannot tell which field is the phone number" is more useful than
  the name of a rule.
- Prefer native elements. A real button or label brings keyboard use, focus and a name for free; a styled `div` needs all of
  that rebuilt.
- A placeholder is not a label, because it disappears while typing.
- Errors need text next to the field and a programmatic link to it. Colour alone does not reach everyone.
- Everything that works with a pointer must work with a keyboard, in a sensible order, with a visible focus and no trap.
- Decorative images need an empty `alt`. An image that carries meaning needs that meaning in words, not its file name.
- Automated checks find only part of the problems. No results means no automatic findings, not an accessible page.
