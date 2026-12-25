---
name: express-review
description: Express specifics
agents: [verification, threat_modeling, functional]
frameworks: [Express]
---
- Middleware runs in the order it is registered. A guard added after a route does not protect that route.
- In Express 4 an error thrown in an `async` handler is not caught: the request hangs or the process ends. Express 5 passes it
  to the error handler. Check the version before you judge.
- `req.query` and `req.body` values can be arrays or objects where the code expects text. Passing them straight into a MongoDB
  filter lets a caller change its meaning, so check the type first.
- `res.sendFile` with a path from the request needs the `root` option.
- `express-session` needs a secret from the environment, `secure`, `httpOnly` and `sameSite` cookies, and a real store. The
  default memory store is for development.
- Merging request bodies into objects can reach `__proto__`. Copy named fields only.
- Body parsers have a size limit. Raising it for the whole application widens every route.
- `trust proxy` set to `true` lets any client choose its own address for rate limits.
