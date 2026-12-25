---
name: spring-review
description: Spring Boot and Spring Security specifics
agents: [verification, threat_modeling, functional]
frameworks: [Spring Boot]
---
- Rules in `authorizeHttpRequests` are read from the top and the first match wins. The last one should close everything else, with
  `anyRequest().authenticated()` or `denyAll()`.
- Switching off CSRF protection is reasonable for a stateless API with bearer tokens, and wrong for form login with a session.
- `@PreAuthorize` works only if method security is enabled, and only on calls that come through the proxy, not from inside the
  same class.
- Actuator: `health` may be public. `env`, `heapdump` and `*` in the exposure list reveal secrets.
- `@Query` with named parameters is safe. A query string joined from values is not, in JPQL either.
- Binding a request straight to an entity lets the caller set any field. Use a separate request class with `@Valid`.
- Without `@Valid` on the parameter, constraint annotations on that class do nothing.
- Expect 400 for failed validation, 401 or a redirect without sign-in, and 403 for a missing role or CSRF token.
- Lazy collections read while writing JSON cause one query per row.
