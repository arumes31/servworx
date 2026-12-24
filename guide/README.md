[← Back to the README](../README.md)

<p align="center">
  <img src="../assets/readme/hero.svg" width="100%" alt="servworx: a self-healing monitor for Docker services. It polls a URL, counts failed checks, restarts the linked containers and confirms the service is back up.">
</p>

<p align="center">
  <a href="https://github.com/arumes31/servworx/actions/workflows/docker-publish.yml"><img src="https://github.com/arumes31/servworx/actions/workflows/docker-publish.yml/badge.svg" alt="Build and Publish Docker Image"></a>
  <a href="https://github.com/arumes31/servworx/actions/workflows/security-scan.yml"><img src="https://github.com/arumes31/servworx/actions/workflows/security-scan.yml/badge.svg" alt="Daily Security Scan"></a>
  <img src="https://img.shields.io/badge/Go-1.27.5+-00ADD8.svg?style=flat-square&logo=go&logoColor=white" alt="Go 1.27.5+">
  <a href="../LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square" alt="License: MIT"></a>
  <img src="https://img.shields.io/github/last-commit/arumes31/servworx?style=flat-square&color=orange" alt="Last commit">
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> •
  <a href="#-key-features">Features</a> •
  <a href="#%EF%B8%8F-how-it-works">How it works</a> •
  <a href="#-technology-stack">Stack</a> •
  <a href="#-configuration-guide">Configuration</a> •
  <a href="#-notification-setup">Notifications</a> •
  <a href="#%EF%B8%8F-security-best-practices">Security</a> •
  <a href="#-development-workflow">Development</a>
</p>

**servworx** watches the HTTP/HTTPS endpoints of your self-hosted services. When one keeps failing, it restarts the Docker containers behind it through the Docker Engine API, then waits out a grace period so a slow boot does not trigger a restart loop. You manage everything from a small web dashboard with live container logs, and get alerts through Webhook, Teams, Telegram, email, Discord, Gotify or Pushover.

It is a single Go binary in a small Alpine image, built for homelabs and small production setups.

<a id="ref-quick-start"></a>
## ⚡ Quick start

```bash
mkdir servworx && cd servworx
curl -fsSLO https://raw.githubusercontent.com/arumes31/servworx/main/docker-compose.ghcr.example.yaml
docker compose -f docker-compose.ghcr.example.yaml up -d
until [ -f config/initial_admin_password ]; do sleep 1; done; cat config/initial_admin_password
```

Keep the compose file in a persistent directory (not `/tmp`): `./config` is mounted relative to it, and `docker compose` needs it for later updates and restarts. The image has a built-in `HEALTHCHECK` on `/login`.

Then sign in as `admin` through a TLS reverse proxy pointing at port `7676` (login is only accepted over HTTPS). Details in [Getting Started](#-getting-started).

<a id="ref-dashboards"></a>
## 📸 Dashboards

<p align="center">
  <img width="881" alt="Dashboard Status Page" src="https://github.com/user-attachments/assets/29a77b6f-32a1-4bbc-a90a-c82e19a24f05" />
</p>
<p align="center">
  <img width="1243" alt="Config and Management Page" src="https://github.com/user-attachments/assets/7d77d667-75c7-4e3c-81f1-02eae578d011" />
</p>

---

<a id="ref-key-features"></a>
## 🌟 Key Features

*   **🔍 Active Service Monitoring**: Continuously polls service endpoints over HTTP/HTTPS with custom interval loops.
*   **🩺 Automatic Container Restart**: Triggers graceful restarts of one or more specified Docker containers using the Docker Engine API when services remain down.
*   **⚙️ In-App Dynamic Configuration**: Add, update, pause, resume, or delete monitored services dynamically through the secure web UI without restarting `servworx`.
*   **⏳ Configurable Grace Periods**: Prevents infinite restart loops by letting containers warm up and stabilize after restarts.
*   **🔒 Built-in User Authentication**: bcrypt-hashed admin login over HTTPS only, with a random first-start password, login throttling and server-side sessions.
*   **📜 Live Container Log Viewer**: Read the last few lines of Docker container logs directly from the dashboard to debug downtime instantly.
*   **🔌 Self-Signed TLS Support**: Skip TLS verification per-service to monitor internal homelab services running with self-signed SSL/TLS certificates.
*   **⚡ Forced Manual Restarts**: Manually trigger container restarts with a single click.

---

<a id="ref-how-it-works"></a>
## ⚙️ How it Works

The following flowchart outlines the lifecycle of a `servworx` monitor loop:

```mermaid
flowchart TD
    Start([Start Health Check Loop]) --> Load[Load Service Configurations]
    Load --> CheckPaused{Is Service Paused?}

    CheckPaused -- Yes --> Wait[Wait for next interval] --> Load
    CheckPaused -- No --> Poll[HTTP/HTTPS Poll to website_url]

    Poll --> CodeCheck{HTTP Status in accepted_status_codes?}

    CodeCheck -- Yes (Healthy) --> Reset[Reset Fail Counter & Mark UP]
    Reset --> Wait

    CodeCheck -- No (Failed) --> Inc[Increment Failure Count]
    Inc --> Threshold{Failures >= retries?}

    Threshold -- No --> Wait
    Threshold -- Yes --> Grace{Grace Period Active?}

    Grace -- Yes --> LogGrace[Log: Skip restart, inside grace period] --> Wait
    Grace -- No --> Restart[Docker Engine API: Restart associated containers]
    Restart --> LogRestart[Log: Container auto-restarted]
    LogRestart --> SetGrace[Initialize Grace Period Timer]
    SetGrace --> ResetCounter[Reset Fail Counter]
    ResetCounter --> Wait
```

---

<a id="ref-technology-stack"></a>
## 🧰 Technology Stack

| Layer | Technology |
| :--- | :--- |
| Language | Go 1.27.5 (single static binary, `CGO_ENABLED=0`) |
| HTTP | Go standard library `net/http` (`ServeMux` method routing, `CrossOriginProtection`), `html/template` |
| Dependencies | `golang.org/x/crypto` v0.59.0 (bcrypt). Nothing else. |
| Storage | JSON files in `/app/config` (`config.json`, `status.json`). No database. |
| Container control | Docker CLI (`docker restart`, `docker logs`) against the Docker socket or a socket proxy |
| Frontend | Server-rendered HTML with vanilla JavaScript. The login page uses a prebuilt Tailwind CSS 3 stylesheet and self-hosted fonts; no CDN or third-party script is loaded. |
| Image | Multi-stage build on `golang:1.27.5-alpine3.24`, runtime on Alpine with `docker-cli` |
| CI | GitHub Actions: golangci-lint, gosec, govulncheck, OSV-Scanner, Trivy, Gitleaks, dependency review, Dependabot |

<a id="ref-project-architecture"></a>
## 🏗️ Project Architecture

One process runs two things: the web server and one monitor goroutine per service. They share state only through the `config` package, which guards the JSON files with locks and hands out copies.

```mermaid
flowchart LR
    Browser -->|HTTPS| Proxy[TLS reverse proxy]
    Proxy -->|HTTP :5000| H[handlers<br/>headers, CSRF check, auth]
    H --> A[auth<br/>in-memory sessions]
    H --> C[config<br/>config.json / status.json]
    M[monitor<br/>one goroutine per service] --> C
    M -->|HEAD/GET| Svc[(Monitored URLs)]
    M -->|docker restart| D[(Docker Engine)]
    H -->|docker logs| D
    M --> N[Notifications<br/>Webhook, Teams, Telegram, SMTP,<br/>Discord, Gotify, Pushover]
```

*   **`cmd/servworx`** wires everything together and handles graceful shutdown.
*   **`internal/handlers`** holds the routes, the security middleware (`Protect`), login throttling and all page/API handlers.
*   **`internal/auth`** keeps sessions in memory. They end on logout, after 24 hours, on a password change and on restart.
*   **`internal/config`** loads, validates and saves the JSON files.
*   **`internal/monitor`** runs the health checks, restarts containers and sends alerts.

---

<a id="ref-getting-started"></a>
## 🚀 Getting Started

<a id="ref-prerequisites"></a>
### Prerequisites

*   [Docker](https://docs.docker.com/get-docker/) installed and running.
*   [Docker Compose](https://docs.docker.com/compose/install/) installed.
*   [Go](https://go.dev/) 1.27.5+ (only if compiling locally).

<a id="ref-installation-setup"></a>
### Installation & Setup

1.  **Clone the Repository**
    ```bash
    git clone https://github.com/arumes31/servworx.git
    cd servworx
    ```

2.  **Build and Start with Docker Compose**
    ```bash
    docker compose up --build -d
    ```
    This builds the secure Go application binary using a multi-stage Alpine build, embeds templates, and starts the container on port `7676`.

3.  **Access the Web Interface**
    servworx listens on **`http://localhost:7676`**. Point your TLS reverse proxy at that port and open the proxy's `https://` address.

    *   **Username**: `admin`
    *   **Initial Password**: generated randomly on first start and written to `./config/initial_admin_password` (inside the container: `/app/config/initial_admin_password`). The file is deleted once you change the password. To choose it yourself, set `ADMIN_PASSWORD` (at least 8 characters) before the first start. It is only used when `config.json` does not exist yet.
    *   Login is only accepted over HTTPS. Put servworx behind a TLS reverse proxy (see [Security Best Practices](#%EF%B8%8F-security-best-practices)).

    > [!NOTE]
    > Installations created by older versions used the default password `changeme`. If it is still set, servworx forces a password change after login. Change it as soon as possible.

---

<a id="ref-deployment-options"></a>
## 📦 Deployment Options

<a id="ref-using-the-pre-built-ghcr-image"></a>
### Using the Pre-Built GHCR Image

If you want to avoid compiling the code locally, use our pre-built image hosted directly on the GitHub Container Registry. Create a `docker-compose.yaml` with the following configuration:

```yaml
services:
  monitor:
    container_name: servworx
    image: ghcr.io/arumes31/servworx:latest
    ports:
      - "7676:5000"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - ./config:/app/config
    security_opt:
      - no-new-privileges:true
    restart: unless-stopped
```

Deploy instantly using:
```bash
docker compose up -d
```

---

<a id="ref-configuration-guide"></a>
## 📘 Configuration Guide

`servworx` persists configurations under the host's `./config` directory, which mounts to `/app/config` inside the container:

*   **`config.json`**: Stores the bcrypt password hashes and the monitored services. Written with mode `0600`. It holds no notification secrets; those stay in environment variables.
*   **`status.json`**: Persists the real-time operational status (uptime/downtime durations, stability counters).

<a id="ref-example-configjson-structure"></a>
### Example `config.json` Structure
Below is an example of an operational configuration file:

```json
{
    "users": {
        "admin": "$2a$10$tQO2U0s..."
    },
    "services": [
        {
            "name": "nginx-web-server",
            "website_url": "https://my-website.local",
            "container_names": "nginx-web,nginx-db",
            "retries": 3,
            "interval": 60,
            "grace_period": 300,
            "accepted_status_codes": [200, 201, 301, 302],
            "paused": false,
            "insecure_skip_verify": true,
            "enable_webhook": false,
            "enable_teams": true,
            "enable_telegram": false,
            "enable_email": true,
            "enable_discord": false,
            "enable_gotify": false,
            "enable_pushover": false,
            "alert_on_failure": true,
            "alert_on_recovery": true,
            "alert_on_restart": true,
            "alert_repeat_interval": 0,
            "alert_max_repeats": 0,
            "quiet_hours_start": "22:00",
            "quiet_hours_end": "07:00",
            "alert_snooze_until": 0
        }
    ]
}
```

<a id="ref-parameter-explanations"></a>
### Parameter Explanations

| Parameter | Type | Default | Description |
| :--- | :---: | :---: | :--- |
| `name` | `string` | *Required* | A unique label for the monitored service (letters, digits, `-` and `_` only, at most 64 characters). |
| `website_url` | `string` | *Required* | The full HTTP/HTTPS URL of the target endpoint to monitor (only `http://` and `https://` are accepted). |
| `container_names` | `string` | *Required* | Comma-separated list of Docker container names to restart on failure. |
| `retries` | `int` | `15` | Number of consecutive failed polling attempts allowed before trigger. |
| `interval` | `int` | `60` (`120` for services added in the UI) | Polling frequency in seconds between health checks. |
| `grace_period` | `int` | `3600` | Prevention window (in seconds) post-restart to let the service fully boot up before triggering another restart. |
| `accepted_status_codes` | `array` | `[200]` | List of HTTP status codes considered healthy and operational (100–599, at most 20). |
| `paused` | `bool` | `false` | Set to `true` to temporarily disable polling and auto-restarting for this service. |
| `insecure_skip_verify` | `bool` | `false` | Skip SSL certificate validation (useful for internal DNS or self-signed certs). |
| `enable_webhook` | `bool` | `false` | Set to `true` to enable Generic Webhook notification alerts for this service. |
| `enable_teams` | `bool` | `false` | Set to `true` to enable Microsoft Teams webhook notification alerts for this service. |
| `enable_telegram` | `bool` | `false` | Set to `true` to enable Telegram bot notification alerts for this service. |
| `enable_email` | `bool` | `false` | Set to `true` to enable SMTP Email notification alerts for this service. |
| `enable_discord` | `bool` | `false` | Set to `true` to enable Discord webhook notification alerts for this service. |
| `enable_gotify` | `bool` | `false` | Set to `true` to enable Gotify notification alerts for this service. |
| `enable_pushover` | `bool` | `false` | Set to `true` to enable Pushover notification alerts for this service. |
| `alert_on_failure` | `bool` | `true` | Send notification when service state changes to Down. |
| `alert_on_recovery` | `bool` | `true` | Send notification when service recovers to Up. |
| `alert_on_restart` | `bool` | `true` | Send notification when a container restart is triggered. |
| `alert_repeat_interval` | `int` | `0` | Interval in seconds to repeat alerts while a service remains down (0 to disable repeat). |
| `alert_max_repeats` | `int` | `0` | Maximum number of repeat alerts to send for a single downtime event (0 for unlimited). |
| `quiet_hours_start` | `string` | `""` | Start time (`HH:MM`, 24h format) for quiet hours suppressing non-recovery alerts. |
| `quiet_hours_end` | `string` | `""` | End time (`HH:MM`, 24h format) for quiet hours suppressing non-recovery alerts. |
| `alert_snooze_until` | `int64` | `0` | Unix timestamp until which non-recovery alerts for this service are snoozed. |

<a id="ref-general-environment-variables"></a>
### General Environment Variables

| Variable | Description |
| :--- | :--- |
| `ADMIN_PASSWORD` | Initial password for the `admin` account, used only on the first start (when `config.json` is created). If unset, a random password is generated and written to `config/initial_admin_password`. |
| `TRUSTED_PROXIES` | Comma-separated IPs or CIDRs of reverse proxies allowed to set `X-Forwarded-Proto` / `X-Forwarded-For`. The keywords `loopback` and `private` (RFC 1918 / RFC 4193 ranges) may be used too. Default: `loopback, private` (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `::1`, `fc00::/7`). Narrow it if untrusted clients can reach the port from a private network. Headers from any other client are ignored, and an invalid entry disables forwarded headers entirely (fail closed). |
| `DOCKER_HOST` | Standard Docker CLI variable. Set it (e.g. `tcp://docker-socket-proxy:2375`) to use a Docker socket proxy instead of mounting `/var/run/docker.sock`. |

---

<a id="ref-notification-setup"></a>
### 🔔 Notification Setup

`servworx` supports optional, multi-channel notifications (Generic Webhooks, MS Teams, Telegram, SMTP Email, Discord, Gotify, and Pushover) to alert you whenever a service's state changes (e.g., from `Up` to `Down`, or `Down` to `Up`) or when a container restart is triggered.

Global notification settings (such as API tokens, endpoints, and credentials) are configured securely using **Docker container environment variables**. Once configured, each monitored service can selectively toggle channels on or off directly from the sleek settings panel on the web dashboard.

> [!NOTE]
> All notification channels are executed asynchronously inside high-performance Go goroutines. Slow endpoints, DNS resolutions, or SMTP handshakes will never block or delay your main health-checking threads.

<a id="ref-1-generic-webhook-enablewebhook"></a>
#### 1. Generic Webhook (`enable_webhook`)
Sends a custom HTTP `POST` request with a JSON payload containing the event details.
* **Environment Variable**: `NOTIFICATION_WEBHOOK_URL` (e.g., `http://your-webhook-endpoint.local/alert`)
* **JSON Payload Format**:
  ```json
  {
    "service": "Nginx Web Server",
    "url": "https://my-website.local",
    "status": "Down",
    "timestamp": "2026-05-30 19:15:30",
    "message": "Service status changed from Up to Down"
  }
  ```

<a id="ref-2-microsoft-teams-enableteams"></a>
#### 2. Microsoft Teams (`enable_teams`)
Dispatches rich, colored Office 365 Connector cards to Microsoft Teams or compatible endpoints.
* **Environment Variable**: `NOTIFICATION_MSTEAMS_URL`
* **Features**: Displays automatic color-coding (vibrant red for downtime, green for recovery) and custom emojis to display event urgency along with metadata on restarted containers.

<a id="ref-3-telegram-bot-enabletelegram"></a>
#### 3. Telegram Bot (`enable_telegram`)
Sends plain-text alerts directly to a specified personal chat, group, or channel.
* **Environment Variables**:
  * `NOTIFICATION_TELEGRAM_TOKEN`: The API token obtained from [@BotFather](https://t.me/BotFather).
  * `NOTIFICATION_TELEGRAM_CHAT_ID`: The unique target chat or channel ID.
  * `NOTIFICATION_TELEGRAM_BASE_URL`: (Optional) Custom Telegram Bot API base URL (defaults to `https://api.telegram.org` if unset).

<a id="ref-4-smtp-email-enableemail"></a>
#### 4. SMTP Email (`enable_email`)
Sends standard plain-text e-mail notifications.
* **Environment Variables**:
  * `NOTIFICATION_SMTP_HOST`: The address of the outgoing mail server (e.g., `smtp.gmail.com`).
  * `NOTIFICATION_SMTP_PORT`: The SMTP server port (usually `587` or `25`).
  * `NOTIFICATION_SMTP_USER`: The authentication email address. *Leave blank for unauthenticated local homelab mail relays.*
  * `NOTIFICATION_SMTP_PASS`: The password or app token for the SMTP server.
  * `NOTIFICATION_SMTP_FROM`: The sender email address.
  * `NOTIFICATION_SMTP_TO`: The destination email address.

<a id="ref-5-discord-enablediscord"></a>
#### 5. Discord (`enable_discord`)
Sends rich embed webhook messages directly to a designated Discord channel.
* **Environment Variable**: `NOTIFICATION_DISCORD_URL` (Discord Webhook URL).
* **Features**: Formatted embed cards with dynamic color highlights (red for outages/restarts, green for recovery) and detailed status descriptions.

<a id="ref-6-gotify-enablegotify"></a>
#### 6. Gotify (`enable_gotify`)
Pushes real-time alerts to a self-hosted Gotify notification server.
* **Environment Variables**:
  * `NOTIFICATION_GOTIFY_URL`: Base URL of your Gotify instance (e.g., `https://gotify.example.local`).
  * `NOTIFICATION_GOTIFY_TOKEN`: Application token generated in Gotify. It is sent in the `X-Gotify-Key` header, never in the URL.

<a id="ref-7-pushover-enablepushover"></a>
#### 7. Pushover (`enable_pushover`)
Delivers push notifications to Android, iOS, and desktop devices via Pushover.
* **Environment Variables**:
  * `NOTIFICATION_PUSHOVER_TOKEN`: Pushover API token / application key.
  * `NOTIFICATION_PUSHOVER_USER`: Pushover user key or group key.

---

<a id="ref-api-endpoints"></a>
### 🌐 API Endpoints

In addition to the interactive web portal, `servworx` provides JSON and AJAX endpoints:

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/status` | Returns the real-time status and metrics of all configured services. |
| `GET` | `/api/logs/stream/{index}` | Server-Sent Events (SSE) stream for live Docker container logs of service `{index}`. |
| `POST` | `/api/notifications/test` | Dispatches a test notification across enabled notification channels. |
| `POST` | `/api/snooze/{index}` | Snoozes non-recovery alerts for service `{index}`. Accepts form parameter `duration` (in minutes; pass `0` to clear snooze). |

---

<a id="ref-security-best-practices"></a>
## 🛡️ Security Best Practices

Since `servworx` communicates directly with the Docker Engine to perform self-healing container management, it requires access to the host's `/var/run/docker.sock`. Below are crucial configuration measures to ensure a secure setup:

1.  **Protect the Admin Account**: Use the generated initial password or set a strong `ADMIN_PASSWORD`, and change it after the first login. Changing the password requires the current password and signs out all other sessions. Failed logins are throttled per client IP and per username with an increasing lockout (up to 30 minutes).
2.  **Restrict Network Access**:
    *   Do not expose port `7676` directly to the open web.
    *   Bind it locally (`127.0.0.1:7676:5000`) and put it behind a secure reverse proxy (like Nginx, Traefik, or Caddy) equipped with TLS/SSL. The proxy must send `X-Forwarded-Proto: https`; if it does not connect from a loopback or private address, list it in `TRUSTED_PROXIES` (setting it, e.g. `TRUSTED_PROXIES=172.18.0.0/16`, also stops other private clients from spoofing these headers).
    *   State-changing requests are only accepted from the servworx origin itself (checked with `Sec-Fetch-Site` / `Origin`), so other sites, including other apps on sibling subdomains, cannot submit forms on your behalf.
    *   Alternatively, access the dashboard exclusively via a secure VPN or overlay network (like WireGuard, Tailscale, or OpenVPN).
3.  **Audit Container Name Inputs**: `servworx` incorporates container name validation patterns to avoid command-injection exploits. Always double-check that you only specify exact, valid Docker container names.
4.  **Least Privilege Docker Sock (Recommended)**: The container runs as root with full access to the Docker API, so a compromise of servworx means control of the Docker host. To limit this, run a Docker socket proxy (e.g. `tecnativa/docker-socket-proxy` with `CONTAINERS=1` and `POST=1`, ideally restricted further to container restart and logs), drop the `/var/run/docker.sock` mount and point servworx at the proxy with `DOCKER_HOST=tcp://docker-socket-proxy:2375`.
5.  **Health Checks Can Reach Internal Hosts**: `website_url` may point at any host the container can reach, including internal services. Only give servworx accounts to people you trust with that network access.
6.  **Pin the Image Version**: Instead of `:latest`, pin a specific image tag (e.g. `ghcr.io/arumes31/servworx:sha-<commit>`) or digest and update it deliberately.
7.  **Keep `no-new-privileges`**: The example compose files set `security_opt: no-new-privileges:true`. Keep it in your own compose file.

<a id="ref-what-servworx-enforces-itself"></a>
### What servworx enforces itself

| Area | Protection |
| :--- | :--- |
| Config files | `config.json` and `status.json` are written atomically (temp file + rename) with mode `0600` |
| Passwords | bcrypt hashes, at least 8 characters, random first-start password, no default credentials |
| Sessions | 256-bit random ID in a `Secure`, `HttpOnly`, `SameSite=Strict` cookie. Valid for 24 hours, revoked on logout and on password change |
| Brute force | Failed logins are throttled per client (IPv6 clients per /64) and per username. Guessing the current password on the change-password page is throttled the same way |
| CSRF | State-changing requests must be same-origin (`Sec-Fetch-Site` / `Origin`) |
| Browser headers | `Content-Security-Policy` limited to servworx's own origin, `X-Frame-Options: DENY`, `X-Content-Type-Options`, `Referrer-Policy`, `Cross-Origin-Opener-Policy`, `Permissions-Policy`, `Strict-Transport-Security` on HTTPS, and `Cache-Control: no-store` on pages and API responses |
| Third parties | No CDN, analytics or remote fonts. Every script, stylesheet and font is served by servworx |
| Input | Server-side validation of every form field (names, URLs, container names, numeric ranges, status codes, quiet hours), form bodies capped at 64 KB, container names passed to Docker after `--` |
| Logs | Control characters are escaped, credentials in notification URLs are redacted, passwords are never logged |

<a id="ref-known-limits"></a>
### Known limits

*   The pages use inline scripts and styles, so the CSP still allows `'unsafe-inline'`. All dynamic values are escaped by `html/template` or written with `textContent`.
*   There is one role: every account is a full administrator. There is no multi-factor authentication; add it at the reverse proxy if you need it.
*   The per-username login lockout means someone who can reach the login page can keep the `admin` account locked for up to 30 minutes at a time. Restrict network access as described above.
*   Sessions live in memory, so a restart signs everyone out.
*   SMTP uses STARTTLS when the server offers it. Use a mail server that requires it.
*   servworx stores no personal data beyond usernames and password hashes. Client IP addresses appear in the container log for failed logins.

---

<a id="ref-project-structure"></a>
## 🏛️ Project Structure

```
.
├── cmd/                          # Command-line entry points
│   └── servworx/
│       └── main.go               # Web server and monitor entry point
├── internal/                     # Private Go packages
│   ├── auth/                     # Sessions and credential generation
│   ├── config/                   # Config load/save, validation, first-start init
│   ├── handlers/                 # HTTP controller logic split by domain
│   │   ├── api_handlers.go       # JSON/SSE endpoints
│   │   ├── web_handlers.go       # HTML page handlers
│   │   ├── helpers.go            # UI formatting and logic helpers
│   │   ├── middleware.go         # Authentication gate
│   │   ├── security.go           # Origin checks, login throttling, trusted proxies
│   │   └── routes.go             # Central router registration
│   └── monitor/                  # Polling engine, Docker restarts, notifications
├── templates/                    # Go HTML layout templates
│   ├── change_password.html      # Authentication profile page
│   ├── config.html               # Main live monitoring dashboard
│   └── login.html                # Web portal login screen
├── static/                       # Static assets served at /static
│   ├── logo.svg                  # Logo and favicon
│   ├── css/                      # Compiled login page CSS and font faces
│   └── fonts/                    # Self-hosted web fonts
├── web/                          # Tailwind source for static/css/login.css (see web/README.md)
├── Dockerfile                    # Multi-stage optimized Docker build instructions
├── docker-compose.yaml           # Runs the published GHCR image (`docker compose up`); `docker compose up --build` runs your checkout instead
├── docker-compose.ghcr.example.yaml # Run the pre-built GHCR image
├── assets/readme/                # README artwork
├── LICENSE                       # MIT License file
├── go.mod                        # Go module file
└── README.md                     # Modern project overview (this file)
```

---

<a id="ref-development-workflow"></a>
## 🔁 Development Workflow

*   Work on a branch and open a pull request; nothing is committed to `main` directly.
*   Commit messages follow Conventional Commits (`fix(docker): ...`, `docs: ...`, `build(deps): ...`).
*   Every pull request that changes code runs [`docker-publish.yml`](../.github/workflows/docker-publish.yml), which calls [`security.yml`](../.github/workflows/security.yml) (tests, golangci-lint, gosec, govulncheck, OSV-Scanner), builds the image and scans it with Trivy. Gitleaks and dependency review run alongside. Pushes to `main` publish the image to GHCR.
*   Dependabot keeps Go modules, GitHub Actions and the base images current.

Run it locally without installing Go:

```bash
docker compose up --build -d
```

The login page stylesheet is generated. After changing classes in `templates/login.html`, rebuild it as described in [`web/README.md`](../web/README.md).

<a id="ref-coding-standards"></a>
## 📐 Coding Standards

*   Format with `gofmt`; the code must pass `golangci-lint` (v2.14.0 in CI) and `gosec` without new findings. A `#nosec` comment needs a reason next to it.
*   Standard library first. A new dependency needs a good reason.
*   Validate every input on the server, even when the form already validates it. Validation helpers live in `internal/config` (`IsValidServiceName`, `IsValidContainerName`).
*   Change config and status only through `config.UpdateConfig` / `config.UpdateStatus`, and re-check indexes inside the callback.
*   Log through `monitor.LogAction`, which escapes control characters. Never log passwords, tokens or notification URLs.
*   Serve scripts, styles and fonts from `static/`. No CDNs.

<a id="ref-testing"></a>
## 🧪 Testing

Tests use only the Go standard library (`testing`, `net/http/httptest`) and sit next to the code as `*_test.go`. They cover sessions, config handling, every HTTP handler, the security middleware, the monitor loop and each notification provider (against local test servers).

```bash
# In Docker (no local Go needed)
docker run --rm -v "$PWD:/src" -w /src golang:1.27.5 go test -race ./...

# Or with a local Go toolchain
go test -race ./...
```

---

<a id="ref-contributing"></a>
## 🤝 Contributing

Contributions are welcome. Open an issue or a pull request.

1. Fork the project and create a branch (`git checkout -b fix/short-description`).
2. Make the change and add or update a test for it. [`internal/handlers/security_test.go`](../internal/handlers/security_test.go) and [`internal/monitor/notification_test.go`](../internal/monitor/notification_test.go) show the usual test style.
3. Run the tests and linters (see [Testing](#-testing) and [Coding Standards](#-coding-standards)).
4. Open a pull request against `main` and wait for CI to pass.

Please report security problems privately through [GitHub security advisories](https://github.com/arumes31/servworx/security/advisories/new) instead of a public issue.

---

<a id="ref-license"></a>
## 📄 License

This project is licensed under the MIT License - see the [LICENSE](../LICENSE) file for details. The bundled fonts keep their own licenses (SIL Open Font License / Apache 2.0, see [`web/README.md`](../web/README.md)).
