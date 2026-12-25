---
name: infrastructure-config
description: Judging container, cloud and pipeline configuration
agents: [verification]
---
- Tell a default for development from a setting that ships. File names, profiles and comments hint at it, but do not prove it.
- Containers: a fixed non-root user, a base image pinned by version or digest, no secrets in build arguments or layers, and only
  the needed ports.
- `EXPOSE` documents a port. Publishing a port on all interfaces is what opens it.
- Mounting the container engine's socket, privileged mode or the host's network gives a container control over the host.
- Cloud rules: "any address" combined with an administration or database port is urgent. For a public web port it is intended.
- Permissions with a wildcard for both action and resource need a named list instead.
- Pipelines: pin third-party actions to a commit, give the token the least rights, and never run code from a stranger's pull
  request with secrets present.
