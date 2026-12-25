---
name: performance
description: Causes of slow or fragile behaviour under load
agents: [verification, threat_modeling, quality]
app_types: [web, api, graphql, microservices, service]
---
- Look first for work that grows with the data: a query inside a loop, a list without a limit, sorting or filtering in memory,
  a missing index on a filtered column.
- Every call to another service needs a timeout. Retries need a limit and growing pauses, or they turn a slow dependency into
  an outage.
- Slow work such as mail, reports and image conversion belongs in a queue, not in the request.
- Bound everything a caller controls: page size, upload size, number of items, depth of nesting.
- Averages hide the bad cases. Read the 95th or 99th percentile together with the error rate, since fast failures look quick.
- Numbers from one small local container compare two versions of the same code. They do not predict production.
