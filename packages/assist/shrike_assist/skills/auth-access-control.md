---
name: auth-access-control
description: Reviewing sign-in, sessions and who may do what
agents: [verification, threat_modeling]
app_types: [web, api, graphql, microservices, service]
---
- Ask two separate questions about each route: is the caller known, and may this caller touch this very object? Code often
  answers only the first.
- An identifier from the request must be looked up together with its owner or tenant. A hard-to-guess id is not a permission.
- Enforce on the server, near the data. Hiding a button or a menu entry protects nothing.
- A guard may live in middleware, a base class, a decorator or a gateway. If the shown code has none, say that it is not
  visible here, not that it is absent.
- Roles, prices, owners and approval flags must not come from fields that the client can add to a request.
- Sessions: a new id after sign-in, an end on sign-out and password change, and a limit in time.
- Tokens: fix the accepted algorithm, and check issuer, audience and expiry. Decoding is not verifying.
- Password reset and invitation links should work once, expire soon, and answer the same way for unknown accounts.
