---
name: laravel-review
description: Laravel specifics
agents: [verification, threat_modeling, functional]
frameworks: [Laravel, Lumen]
---
- Protection comes from middleware on the route, its group or the controller. Read all three before calling a route open.
- Route model binding loads the record but does not ask who may see it. Look for `authorize`, a policy or a scoped query.
- `$guarded = []` together with `$request->all()` lets a caller set any column. Prefer `$request->validated()`.
- Blade's `{{ }}` escapes and `{!! !!}` does not.
- `DB::raw`, `whereRaw` and `orderByRaw` need bindings, or a list of allowed columns.
- `APP_DEBUG=true` shows configuration on error pages. `APP_KEY` protects cookies and encrypted data, so a published key must be
  replaced.
- Routes in the `web` group check CSRF tokens; those in `api` do not and should not depend on the session cookie.
- Failed validation gives 422 with JSON when the client asks for JSON, and otherwise a redirect back. Send
  `Accept: application/json` in API tests.
- Files on the `public` disk can be opened by anyone who has the address.
