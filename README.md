<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg">
  <img src=".github/assets/banner-light.svg" width="100%" alt="servworx — Monitor Docker services and restart failed containers">
</picture>

**Restart Docker services only after repeated failed health checks.**

<a href="#quick-start">Quick start</a> · <a href="guide/README.md">Reference</a> · <a href="https://github.com/arumes31/servworx/issues">Support</a>

</div>

[![CI][badge-ci]][ci-link] [![GHCR][badge-pkg]][pkg-link] [![GitHub stars][badge-stars]][stars-link] [![Issues][badge-issues]][issues-link] [![MIT license][badge-license]][license-link]

<p align="center"><img width="881" alt="Actual servworx dashboard showing service status" src="https://github.com/user-attachments/assets/29a77b6f-32a1-4bbc-a90a-c82e19a24f05"></p>

<details>
<summary>Contents</summary>

- [Features](#features)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Installation](#installation)
- [Configuration](#configuration)
- [Documentation](#documentation)
- [Contributing and support](#contributing-and-support)
- [License](#license)

</details>

## Features

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/features-dark.svg">
  <img src=".github/assets/features-light.svg" width="100%" alt="servworx feature overview: HTTP monitoring, Managed restarts, Startup grace, Live logs, Alert channels, Admin UI">
</picture>

- Watch HTTP/HTTPS health endpoints and restart only the Docker containers linked to a service that stays unhealthy.
- Allow a startup grace period so a slow boot does not turn into a restart loop.
- Inspect logs and manage services in the dashboard. Send alerts through supported channels such as webhook, email or Telegram.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/how-it-works-dark.svg">
  <img src=".github/assets/how-it-works-light.svg" width="100%" alt="servworx illustrated workflow: Poll the service, Check failure count, Restart and verify">
</picture>

The monitor polls each service URL. Once the configured number of checks fails, it asks Docker to restart the associated containers. It waits for the grace period before checking recovery again.

## Quick start

On a Linux host with Docker and Compose v2, run these commands from a new persistent directory:

```sh
curl -fsSLO https://raw.githubusercontent.com/arumes31/servworx/main/docker-compose.ghcr.example.yaml
docker compose -f docker-compose.ghcr.example.yaml up -d --wait
test -s config/initial_admin_password && cat config/initial_admin_password
```

Read the password privately. Sign in as `admin` through an **HTTPS reverse proxy** pointing to port `7676`; direct plain HTTP login is not supported. Change the initial password before exposing the service. See the [security and reverse-proxy notes](guide/README.md#ref-security-best-practices).

## Installation

<details open>
<summary>Docker (GHCR)</summary>

The [example Compose file](docker-compose.ghcr.example.yaml) uses the published image, persists `./config`, and gives the app access to Docker. The image checked in the registry is **linux/amd64**. Use `:latest` for the maintained main-branch image, or pin the following verified full commit tag or its digest:

| Tag | What it means |
| --- | --- |
| `ghcr.io/arumes31/servworx:latest` | Rolling main-branch image; not immutable. |
| `ghcr.io/arumes31/servworx:sha-ddaf9288d92e10c4ae7c2e044f9ef5eb2ddd6f4f` | A verified exact commit tag. |
| `ghcr.io/arumes31/servworx@sha256:4262b5494748557fa09808fdb811d140502d521b47245f5fabc0490ac84fed5a` | The verified immutable digest for that commit image. |

Before changing versions, back up the mounted config and record the old image digest. After selecting the replacement image, use `docker compose -f docker-compose.ghcr.example.yaml pull` then `docker compose -f docker-compose.ghcr.example.yaml up -d --wait`.

The Docker API is privileged. Do not expose it on the network; use a constrained Docker socket proxy if practical. Keep the checked-in monitoring permissions and don't mount the Docker socket for unrelated services.

</details>

<details>
<summary>Docker run: alternative</summary>

For a reverse proxy on the same host, bind the port to loopback:

```sh
mkdir -p config
docker run -d --name servworx --restart unless-stopped \
  -p 127.0.0.1:7676:5000 -e TZ=UTC \
  -v "$PWD/config:/app/config" -v /var/run/docker.sock:/var/run/docker.sock \
  --security-opt no-new-privileges:true ghcr.io/arumes31/servworx:latest
```

If your proxy runs in Docker, configure its actual network and origin instead of assuming it can reach host loopback. The [full reference](guide/README.md#ref-deployment-options) covers the local build and other deployment options.

</details>

## Configuration

| Variable | Default | Required | Description |
| --- | --- | --- | --- |
| `TZ` | `UTC` in the Compose example | No | Runtime timezone. |
| `ADMIN_PASSWORD` | Generated if unset | No | First-start password; changing it does not reset an existing admin. |
| `TRUSTED_PROXIES` | Loopback and private ranges | Proxy setups | Narrow to the actual reverse-proxy network. |
| `DOCKER_HOST` | Local socket | No | Alternate endpoint for a constrained socket proxy. |
| `NOTIFICATION_*` | Unset | No | Optional alert channels; see the notifications section. |


### Troubleshooting

- If the admin login fails over HTTP, use the HTTPS proxy URL and check the trusted proxy setting.
- If a restart is never attempted, verify the container names and Docker API access before adjusting failure thresholds.
- If port `7676` is already taken, adjust the host mapping and the proxy origin together.
- Check the app health separately from the downstream services it monitors.

## Documentation

- [Detailed setup](guide/README.md#ref-getting-started)
- [Configuration and alert channels](guide/README.md#ref-configuration-guide)
- [Security boundaries and known limits](guide/README.md#ref-security-best-practices)
- [Development and testing](guide/README.md#ref-development-workflow)

## Contributing and support

Open an [issue](https://github.com/arumes31/servworx/issues) with the app version, platform, and reproducible steps. Remove credentials, tokens, private hosts, and personal data from logs. Report vulnerabilities through [GitHub security advisories](https://github.com/arumes31/servworx/security/advisories/new), not a public issue.

For implementation changes, use the test and development instructions in the [reference](guide/README.md).

## Star history

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/svg?repos=arumes31/servworx&amp;type=Date&amp;theme=dark">
  <img src="https://api.star-history.com/svg?repos=arumes31/servworx&amp;type=Date" alt="Star history for servworx">
</picture>

## License

[MIT](LICENSE).

[badge-ci]: https://img.shields.io/github/actions/workflow/status/arumes31/servworx/docker-publish.yml?branch=main&style=flat-square&labelColor=black&logo=githubactions
[ci-link]: https://github.com/arumes31/servworx/actions/workflows/docker-publish.yml
[badge-pkg]: https://img.shields.io/badge/GHCR-servworx-2486ed?style=flat-square&labelColor=black&logo=docker
[pkg-link]: https://github.com/arumes31/servworx/pkgs/container/servworx
[badge-stars]: https://img.shields.io/github/stars/arumes31/servworx?style=flat-square&labelColor=black&logo=github
[stars-link]: https://github.com/arumes31/servworx/stargazers
[badge-issues]: https://img.shields.io/github/issues/arumes31/servworx?style=flat-square&labelColor=black&logo=github
[issues-link]: https://github.com/arumes31/servworx/issues
[badge-license]: https://img.shields.io/github/license/arumes31/servworx?style=flat-square&labelColor=black
[license-link]: LICENSE
