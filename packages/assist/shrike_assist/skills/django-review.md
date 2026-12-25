---
name: django-review
description: Django and Django REST Framework specifics
agents: [verification, threat_modeling, functional]
frameworks: [Django, Django REST Framework]
---
- Templates escape values. Look for `mark_safe`, the `safe` filter, `autoescape off` and `format_html` with prepared strings.
- The ORM binds parameters. `raw()`, `extra()`, `RawSQL` and cursor calls are safe only if values go in as parameters.
- `csrf_exempt` is a concern on a view that relies on the session cookie, and expected on a signed webhook.
- In REST Framework, check `DEFAULT_PERMISSION_CLASSES`. Its built-in default allows everyone. `get_queryset` should filter by
  the user, and serializers with `fields = "__all__"` expose columns that are added later.
- Object permissions run in `get_object()`. A view that fetches the object itself must call `check_object_permissions`.
- Shipped settings: `DEBUG` off, exact `ALLOWED_HOSTS`, a secret key from the environment, secure cookie flags.
- Expect 403 for a missing CSRF token, 400 for invalid serializer data, and a redirect to the sign-in page from
  `login_required`.
- Unnecessary queries: a loop over related objects without `select_related` or `prefetch_related`.
