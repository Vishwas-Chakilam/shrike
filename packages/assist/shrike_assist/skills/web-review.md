---
name: web-review
description: Browser-facing weaknesses and how to judge them
agents: [verification, threat_modeling, browser]
app_types: [web]
---
- Script injection depends on where a value lands: HTML text, an attribute, a URL and a script block each need their own
  encoding. A template that escapes by default is safe until someone marks a value as safe or builds HTML by hand.
- Request forgery matters when a cookie alone authenticates a request that changes something. Bearer tokens in a header are not
  sent by the browser on its own, so say so instead of repeating the generic advice.
- Session cookies: Secure, HttpOnly and a SameSite value. A preference cookie without HttpOnly is usually fine.
- A missing header is a lost safety net, not a breach. Name what it would have limited on this page.
- Redirect targets and fetched URLs taken from the request need a list of allowed hosts. Checking how a string starts is not
  enough.
- Uploads: check type and size on the server, choose the stored name yourself, and serve files so that they cannot run as pages.
