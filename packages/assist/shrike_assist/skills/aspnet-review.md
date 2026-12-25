---
name: aspnet-review
description: ASP.NET Core specifics
agents: [verification, threat_modeling, functional]
frameworks: [ASP.NET Core]
---
- `UseAuthentication` must come before `UseAuthorization`, and both before the endpoints they protect.
- Without a fallback policy, an endpoint that has no `[Authorize]` is public. `[AllowAnonymous]` wins over `[Authorize]`, also
  when it stands on the controller.
- Minimal API endpoints need `RequireAuthorization()` on the endpoint or its group.
- `[ApiController]` answers 400 by itself when the model is invalid. Without it the action must check `ModelState`.
- Binding to an entity accepts every public property. Use a request type with only the intended fields.
- Razor encodes output; `Html.Raw` does not.
- `FromSqlRaw` with a joined string is injectable. `FromSqlInterpolated` and `FromSql` turn the values into parameters.
- Form posts that use cookies need antiforgery validation. Razor Pages have it by default; controllers need an attribute or filter.
- The developer exception page belongs only in the Development environment.
- With cookie sign-in, a missing login gives a redirect for pages. APIs should answer 401 or 403 instead.
