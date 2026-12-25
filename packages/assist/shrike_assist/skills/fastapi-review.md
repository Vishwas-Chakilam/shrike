---
name: fastapi-review
description: FastAPI and Starlette specifics
agents: [verification, threat_modeling, functional]
frameworks: [FastAPI, Starlette]
---
- Invalid input gives 422 with a list of problems. Expect 422, not 400, unless the application installs its own handler.
- Protection usually sits in `Depends` or `Security`: on the route, the router or the whole application. Check all three before
  calling a route open.
- A dependency that returns `None` for an unknown user protects nothing unless the route checks the value.
- `response_model` filters what leaves the server. Returning a database object without it can expose password hashes.
- Input models ignore unknown fields by default. Copying a whole model into a record can still set fields such as `is_admin`.
- An `async def` route that calls a blocking library stops every other request. Plain `def` routes run in a thread pool.
- With `allow_credentials=True`, name the allowed origins one by one.
- `/docs` and `/openapi.json` are public by default. That is a decision to confirm, not automatically a weakness.
