---
name: api-testing
description: What to check in HTTP and GraphQL APIs
agents: [functional, api, quality, verification]
app_types: [api, graphql, microservices]
---
- Bad input deserves a 4xx answer. A 5xx for malformed JSON, a missing field or text in place of a number is a defect, because
  it shows an unhandled error.
- Usual meanings: 400 or 422 invalid, 401 not signed in, 403 signed in but not allowed, 404 absent or hidden from this
  caller, 405 wrong method, 409 conflict, 415 wrong content type. Accept alternatives that a framework is known to use.
- Lists need an upper limit on page size. Try 0, 1, the documented maximum and one more, and a page after the last.
- Repeating a PUT or DELETE should leave the same state. A repeated POST that takes money or stock needs an idempotency key
  or a clear refusal.
- An error body should help the caller without giving away a stack trace, SQL or an internal host name.
- Compare the answer with the published schema: missing required keys, null where none is allowed, a changed type.
- GraphQL often reports errors with status 200, so read `errors`. Queries need limits on depth and cost.
