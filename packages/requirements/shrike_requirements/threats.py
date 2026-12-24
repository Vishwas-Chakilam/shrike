"""STRIDE rules over the manifest. Every threat names something the manifest really contains."""

from __future__ import annotations

from collections.abc import Iterator

from shrike.contracts import Endpoint, Manifest, Threat, ThreatModel
from shrike.discovery.locks import is_transitive

SPOOFING, TAMPERING, REPUDIATION = "Spoofing", "Tampering", "Repudiation"
DISCLOSURE, DENIAL, ELEVATION = "Information disclosure", "Denial of service", "Elevation of privilege"
STRIDE = (SPOOFING, TAMPERING, REPUDIATION, DISCLOSURE, DENIAL, ELEVATION)
WRITES = {"POST", "PUT", "PATCH", "DELETE", "ANY"}
APPLICATION, SOURCE, ENVIRONMENT, PACKAGES = "The application", "Source code", "Secrets in the environment", "Third-party packages"
CLIENT = "Client to application"


def served(manifest: Manifest) -> bool:
    return bool(manifest.endpoints or {"web", "api", "graphql"} & set(manifest.app_types))


def _listing(names: list[str], limit: int = 5) -> str:
    unique = list(dict.fromkeys(names))
    more = f" and {len(unique) - limit} more" if len(unique) > limit else ""
    return ", ".join(unique[:limit]) + more


def _name(endpoint: Endpoint) -> str:
    return f"{endpoint.method} {endpoint.path}"


def _secret_names(manifest: Manifest) -> list[str]:
    words = ("SECRET", "TOKEN", "PASSWORD", "KEY", "DATABASE_URL", "DSN", "CREDENTIAL")
    return [item.name for item in manifest.env_vars if any(word in item.name.upper() for word in words)]


def _by_category(manifest: Manifest) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {}
    for item in manifest.sensitive_data:
        groups.setdefault(item.detail.partition(";")[0], []).append(item.name)
    return dict(sorted(groups.items()))


def assets(manifest: Manifest) -> list[str]:
    found = [APPLICATION, SOURCE]
    found += [f"{category.capitalize()} data ({_listing(sorted(set(names)))})"
              for category, names in _by_category(manifest).items()]
    found += [f"Data in {item.name}" for item in manifest.data_stores[:20]]
    if _secret_names(manifest):
        found.append(ENVIRONMENT)
    if manifest.auth:
        found.append("User accounts and sessions")
    if manifest.dependencies:
        found.append(PACKAGES)
    if "ai_agent" in manifest.app_types:
        found.append("Model prompts and tool permissions")
    return found


def boundaries(manifest: Manifest) -> list[str]:
    types, found = set(manifest.app_types), []
    if served(manifest):
        found.append(CLIENT)
    if "cli" in types:
        found.append("Command line input to application")
    if "desktop" in types:
        found.append("Desktop user session to application")
    found += [f"Application to {item.name}" for item in manifest.data_stores[:20]]
    found += [f"Application to external service {item.name}" for item in manifest.integrations[:20]]
    if "microservices" in types:
        found.append("Service to service")
    if manifest.dockerfiles or manifest.compose_files:
        found.append("Container to host")
    if manifest.dependencies:
        found.append("Package registries to build")
    if "ai_agent" in types:
        found.append("Untrusted content to language model")
    return found


def data_flows(manifest: Manifest) -> list[str]:
    flows = []
    if manifest.endpoints:
        flows.append(f"Client -> application over HTTP ({len(manifest.endpoints)} endpoints)")
    for item in manifest.sensitive_data:
        if item.detail.endswith("read from a request") or item.detail.endswith("form field"):
            flows.append(f"Client -> {item.file}: {item.name}")
        elif item.detail.endswith("written to a log"):
            flows.append(f"{item.file} -> logs: {item.name}")
    flows += [f"Application -> {item.name}" for item in (*manifest.data_stores[:20], *manifest.integrations[:20])]
    if manifest.env_vars:
        flows.append(f"Environment -> application ({len({item.name for item in manifest.env_vars})} variables)")
    return list(dict.fromkeys(flows))[:100]


def rules(manifest: Manifest) -> Iterator[tuple[str, str, str, str, str, list[str]]]:
    """(stride, title, asset, boundary, description, mitigations)"""
    types = set(manifest.app_types)
    writes = [item for item in manifest.endpoints if item.method in WRITES]
    open_writes = [_name(item) for item in writes if not item.auth_hint]
    with_ids = [_name(item) for item in manifest.endpoints if "{" in item.path]
    admin = [item for item in manifest.endpoints if "admin" in item.path.lower()]
    stores = [item.name for item in manifest.data_stores]
    first_store = f"Data in {stores[0]}" if stores else APPLICATION
    if served(manifest):
        if manifest.auth:
            yield (SPOOFING, "Stolen or guessed credentials are used to act as another user",
                   "User accounts and sessions", CLIENT,
                   (f"The application uses {_listing([item.name for item in manifest.auth])}. Weak passwords, missing "
                   "rate limits or long-lived tokens would let an attacker take over accounts."),
                   ["Rate-limit and monitor login attempts", "Expire and rotate sessions and tokens",
                    "Offer multi-factor authentication for privileged accounts"])
        else:
            yield (SPOOFING, "Callers cannot be identified", first_store, CLIENT,
                   ("No authentication mechanism was recognized. If any function is meant for known users only, anyone who "
                   "can reach the application can use it."),
                   ["Authenticate callers, or document that the application is public",
                    "Restrict network access where authentication is not possible"])
        if open_writes:
            yield (ELEVATION, "State-changing endpoints may be reachable without authorization", first_store, CLIENT,
                   (f"No guard was recognized on {len(open_writes)} state-changing endpoint(s): {_listing(open_writes)}. "
                   "Static analysis cannot see every form of protection, so these need review."),
                   ["Deny by default and declare public endpoints explicitly", "Test each endpoint without credentials"])
        if with_ids:
            yield (ELEVATION, "Object identifiers may give access to other users' records", first_store, CLIENT,
                   (f"Endpoints take an identifier from the caller: {_listing(with_ids)}. Each must check that the caller "
                   "may access that object."),
                   ["Check ownership for every object access", "Test with two accounts of the same role"])
        if admin:
            yield (ELEVATION, "Administrative functions are exposed on the same interface", first_store, CLIENT,
                   f"Administrative endpoints: {_listing([_name(item) for item in admin])}.",
                   ["Require an administrator role on the server for each of them",
                    "Limit administrative endpoints to a trusted network"])
        yield (TAMPERING, "Crafted request data reaches interpreters or storage", first_store, CLIENT,
               "Path, query, header and body values are controlled by the client" + (
                   f" and can influence queries to {_listing(stores)}." if stores else "."),
               ["Validate input against a schema at the boundary", "Use parameterized queries and output encoding"])
        yield (DENIAL, "Expensive or unbounded requests exhaust the application", first_store, CLIENT,
               "Any reachable endpoint can be called repeatedly or with very large input.",
               ["Limit request size, page size and execution time", "Apply rate limits per client"])
        if writes:
            yield (REPUDIATION, "Changes cannot be traced to a user", first_store, CLIENT,
                   f"{len(writes)} endpoint(s) change state. Without an audit trail, misuse cannot be investigated.",
                   ["Record who changed what and when, in append-only storage", "Protect logs from modification"])
    if "graphql" in types:
        yield (DENIAL, "Nested GraphQL queries multiply work", first_store, CLIENT,
               "Clients choose the depth and breadth of GraphQL queries.",
               ["Limit query depth and complexity", "Disable introspection in production if the schema is private"])
    for category, names in _by_category(manifest).items():
        asset = f"{category.capitalize()} data ({_listing(sorted(set(names)))})"
        logged = [f"{item.name} ({item.file})" for item in manifest.sensitive_data
                  if item.detail.startswith(f"{category};") and item.detail.endswith("written to a log")]
        yield (DISCLOSURE, f"{category.capitalize()} data is exposed in storage, responses or logs", asset,
               CLIENT if served(manifest) else "", f"The code handles {_listing(sorted(set(names)))}." + (
                   f" Values appear to be written to a log: {_listing(logged)}." if logged else ""),
               ["Collect and return only the fields that are needed", "Encrypt in transit and at rest",
                "Keep sensitive values out of logs and error messages"])
    if names := _secret_names(manifest):
        yield (DISCLOSURE, "Configuration secrets leak", ENVIRONMENT, "",
               f"The application expects secrets in {_listing(names)}.",
               ["Load secrets from a secret manager", "Never commit or log them, and rotate them regularly"])
    for name in stores[:10]:
        yield (TAMPERING, f"Direct access to {name} bypasses the application", f"Data in {name}",
               f"Application to {name}", (f"Anyone who can reach {name} with valid or default credentials can read and "
               "change its data without the application's checks."),
               ["Use a dedicated account with the least privileges", "Do not expose it outside the private network"])
    if manifest.integrations:
        name = manifest.integrations[0].name
        yield (SPOOFING, "Responses or callbacks from external services are forged", first_store,
               f"Application to external service {name}",
               f"The application relies on {_listing([item.name for item in manifest.integrations])}.",
               ["Verify TLS certificates and webhook signatures", "Validate responses and handle outages"])
    if "microservices" in types:
        yield (SPOOFING, "A compromised service impersonates another", first_store, "Service to service",
               "Services that trust the network alone accept requests from any container on it.",
               ["Authenticate service-to-service calls", "Segment networks so services reach only what they need"])
    if manifest.dockerfiles or manifest.compose_files:
        yield (ELEVATION, "A compromised container gains more privileges", APPLICATION, "Container to host",
               f"Container definitions: {_listing([*manifest.dockerfiles, *manifest.compose_files])}.",
               ["Run as a non-root user with a read-only filesystem", "Drop capabilities and avoid host mounts"])
    if manifest.dependencies:
        ecosystems = sorted({item.ecosystem for item in manifest.dependencies})
        transitive = sum(is_transitive(item) for item in manifest.dependencies)
        yield (TAMPERING, "A malicious or vulnerable package enters the build", PACKAGES, "Package registries to build",
               f"{len(manifest.dependencies) - transitive} direct and {transitive} transitive dependencies from {_listing(ecosystems)}.",
               ["Pin versions with a lockfile and verify hashes", "Scan dependencies on every change"])
    if "cli" in types:
        yield (TAMPERING, "Arguments or files change what a command does", APPLICATION, "Command line input to application",
               "Arguments, environment variables and input files may come from less trusted sources, such as scripts.",
               ["Validate arguments and paths", "Never build shell commands from input"])
    if "desktop" in types:
        yield (TAMPERING, "Local files or updates are replaced", APPLICATION, "Desktop user session to application",
               "Other software in the same user session can change files the application trusts.",
               ["Sign releases and verify updates", "Keep web content isolated from native functions"])
    if "ai_agent" in types:
        prompts, boundary = "Model prompts and tool permissions", "Untrusted content to language model"
        yield (ELEVATION, "Injected instructions make the model misuse its tools", prompts, boundary,
               "Documents, web pages or user messages can contain instructions that the model follows.",
               ["Authorize tool calls outside the model", "Give tools the least privileges and require approval for risk"])
        yield (DISCLOSURE, "Sensitive data is sent to or revealed by the model", prompts, boundary,
               "Prompts may contain secrets or personal data, and answers may repeat them to other users.",
               ["Redact prompts", "Separate the context of different users and treat model output as untrusted"])


def build(manifest: Manifest) -> ThreatModel:
    threats = [Threat(threat_id=f"THREAT-{number:03d}", stride=stride, title=title, asset=asset, boundary=boundary,
                      description=description, mitigations=mitigations, source="rule")
               for number, (stride, title, asset, boundary, description, mitigations) in enumerate(rules(manifest), 1)]
    return ThreatModel(assets=assets(manifest), trust_boundaries=boundaries(manifest), data_flows=data_flows(manifest),
                       threats=threats)
