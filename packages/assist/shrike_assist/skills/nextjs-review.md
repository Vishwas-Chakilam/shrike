---
name: nextjs-review
description: Next.js specifics
agents: [verification, threat_modeling, functional]
frameworks: [Next.js]
---
- Server Actions and route handlers are public endpoints, even when only one page uses them. Each must check the caller and
  validate its arguments itself.
- Do not rely on middleware alone for access control. Check again where the data is read.
- Everything passed from a server component to a client component is sent to the browser. Pass chosen fields, not the record.
- Variables that begin with `NEXT_PUBLIC_` are built into the browser code. A secret there is already published.
- React escapes text. `dangerouslySetInnerHTML` and links built from user input, such as `javascript:` addresses, are the gaps.
- Caching can show one user's page to another if a personal answer is stored as shared. Look at how the route is made dynamic.
- `images.remotePatterns` with a wildcard host turns the image optimizer into an open proxy.
- Dynamic segments always arrive as text. Test a missing record: it should give the not-found page with status 404.
