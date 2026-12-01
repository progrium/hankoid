# Spec

hankoid as built: what operators configure, what clients and resources can rely on, and what it stores. Proposals under [design/](../design/README.md) say why it's this way; this directory only describes what exists, and the PR that finishes a proposal updates it.

| File | Covers |
| --- | --- |
| [config.md](config.md) | hankoid's keys in the Hanko config file, their defaults, environment variables, and client IPs behind proxies |
| [cli.md](cli.md) | The commands hankoid adds or replaces, and the credentials file |
| [oidc.md](oidc.md) | The OIDC provider, device sign-in, and the contract for protected resources |
| [gateway.md](gateway.md) | The built-in 9P-over-WebSocket gateway |
| [storage.md](storage.md) | The `hankoid` Postgres schema and its migrations |
| [admin-ui.md](admin-ui.md) | How the admin UI is generated from Hanko's admin OpenAPI spec |

The [main README](../README.md) is the operator's guide: setting up admin access and clients, the production checklist, and running it locally or in Docker.
