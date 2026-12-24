"""The architecture map, as a Mermaid flowchart. Labels come from the project, so they are strictly filtered."""

from __future__ import annotations

import re
from collections.abc import Iterable

from shrike.contracts import Manifest
from shrike.discovery.infra import Service

MAX_NODES = 40


def label(text: str) -> str:
    """Only characters with no meaning in Mermaid or HTML survive, so a name cannot add nodes or markup."""
    return " ".join(re.sub(r"[^\w .,:/@+()-]", " ", text).split())[:60] or "unnamed"


def architecture(manifest: Manifest, services: Iterable[Service]) -> str:
    lines = ["flowchart LR"]
    nodes: dict[str, str] = {}

    def node(key: str, text: str, shape: str = '["{}"]') -> str | None:
        if key not in nodes:
            if len(nodes) >= MAX_NODES:
                return None
            nodes[key] = f"n{len(nodes) + 1}"
            lines.append(f"  {nodes[key]}{shape.format(label(text))}")
        return nodes[key]

    def edge(source: str | None, target: str | None, text: str = "") -> None:
        if source and target:
            line = f"  {source} -->{f'|{label(text)}|' if text else ''} {target}"
            if line not in lines:
                lines.append(line)

    types = set(manifest.app_types)
    listed = list(services)
    built = [service for service in listed if service.built]
    frameworks = ", ".join(item.name for item in manifest.frameworks[:3])
    if len(built) > 1:
        applications = [node(f"service {item.name}", item.name) for item in built]
        for item in built:
            for other in item.depends_on:
                peer = next((service for service in listed if service.name == other), None)
                if peer and not peer.store:
                    edge(node(f"service {item.name}", item.name), node(f"service {peer.name}", peer.name))
    else:
        applications = [node("application", f"Application ({frameworks})" if frameworks else "Application")]
    if types & {"web", "api", "graphql", "microservices"}:
        for application in applications[:1] if len(built) > 1 else applications:
            edge(node("client", "Browser or API client", '(["{}"])'), application,
                 f"HTTP, {len(manifest.endpoints)} endpoints" if manifest.endpoints else "HTTP")
    if types & {"cli", "desktop"}:
        edge(node("user", "Local user", '(["{}"])'), applications[0], "commands" if "cli" in types else "UI")
    for store in manifest.data_stores[:12]:
        target = node(f"store {store.name}", store.name, '[("{}")]')
        owners = [node(f"service {item.name}", item.name) for item in built if len(built) > 1 and any(
            peer.store == store.name and peer.name in item.depends_on for peer in listed)]
        for owner in owners or applications[:1]:
            edge(owner, target)
    for service in manifest.integrations[:12]:
        edge(applications[0], node(f"external {service.name}", service.name, '{{{{"{}"}}}}'), "external")
    return "\n".join(lines) + "\n"
