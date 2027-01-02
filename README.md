# Network Command Center

Self-hosted network monitoring, SLA uptime, speedtest, and LAN diagnostics in a single Docker container. Built with FastAPI, SQLite, and Chart.js.

Runs out of the box on any home network in universal mode (zero hardware dependencies), with optional modular adapters for router and fiber ONT telemetry.

## Overview

Most homelab monitoring stacks require running three or four separate containers (a speedtest tracker, an uptime monitor, a latency grapher, and a LAN scanner). Network Command Center consolidates those core workflows into one lightweight Python process backed by a single SQLite file.

## Screenshots

### Overview (Auto-adapts to GitHub Dark / Light theme)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/overview-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/overview-light.png">
  <img alt="Network Command Center Overview" src="docs/overview-dark.png">
</picture>

<details>
<summary>View Light Mode, Devices &amp; QoS, Parental &amp; DNS Controls, and Offline Wi-Fi QR screenshots</summary>

#### Overview (Crisp Light Glass)
![Overview Light Mode](docs/overview-light.png)

#### LAN / Wi-Fi Devices, Per-Client QoS &amp; Bandwidth Usage Ranking
![Devices and QoS](docs/devices.png)

#### Parental Controls &amp; DNS Blocking (AdGuard Home)
![Parental and DNS Controls](docs/parental.png)

#### Offline Wi-Fi QR Code Sharing (Pure-JS Client-Side SVG/PNG)
![Offline Wi-Fi QR Code](docs/wifi-qr.png)

</details>

## Features

- **Multi-layer latency monitoring**: Continuously pings your Router, optional Fiber ONT/Modem, and Internet target (`1.1.1.1`) to separate local LAN/Wi-Fi faults from upstream ISP outages.
- **Internet SLA & incident timeline**: Rolling 24h / 7d / 30d uptime percentages, 24-hour status bar, grouped outage incidents with duration, and one-click plain-text ISP trouble report copy.
- **Three-mode live speedtest**:
  - **Cloudflare Edge**: Built-in multi-stream HTTPS engine (6 download streams, 4 upload streams) with zero CGNAT rate limits, trimmed jitter, loaded latency (bufferbloat grade), and network quality ratings (Video Streaming, Online Gaming, Video Chatting).
  - **Ookla CLI**: Nearest server picker and official result links, with automatic fallback to Cloudflare Edge if rate-limited.
  - **Local LAN / Wi-Fi**: Self-hosted browser-to-server throughput and jitter test for checking Wi-Fi 5G/2.4G and Gigabit LAN speeds without internet traffic.
- **Custom uptime monitors**: Monitor HTTP/HTTPS URLs, ICMP Ping hosts, and TCP ports (`host:port`) with 24h uptime calculation, response time tracking, and down/recovery alerts.
- **LAN inventory, Trusted MAC, Per-Client QoS & Bandwidth Ranking**: Periodic ARP and `nmap` discovery with custom device names, unknown-device alerts, one-click Wake-on-LAN magic packets, daily/total per-client bandwidth ranking with CSV export, and per-client download/upload speed limits (QoS) on supported routers.
- **Offline Wi-Fi QR Code sharing**: 100% client-side pure-JS QR code generator (zero external APIs) with PNG download and one-click password copy. Auto-populates 2.4G/5G SSID and credentials on supported routers, or accepts custom credentials for any router.
- **Optional hardware & DNS adapters**:
  - `ROUTER_DRIVER=tenda_ax`: Live WAN Mbps sparklines, Wi-Fi 5G/2.4G SSIDs and client counts, per-client RSSI/link rates, cached session persistence, per-client QoS speed limits, remote MAC blacklist/unblock, and remote reboot.
  - `ONT_DRIVER=huawei_eg8145v5`: GPON Optical Rx/Tx power (dBm) with fiber health gauge, transceiver temperature, CPU/RAM load, LAN 1-4 link states, and reboot-persistent monthly bandwidth quota with configurable ISP FUP alert bar.
  - `ADGUARD_URL` (AdGuard Home): Optional Parental Controls & DNS Blocking tab with live query/blocked stats, one-click global DNS protection toggle, one-click service blocking (TikTok, YouTube, Instagram, gaming platforms, etc.), and custom domain blocklist rules.
  - Leave any adapter unset or `none` to hide unused hardware/DNS panels automatically.
- **Homelab integrations, exports & backup**: Prometheus `/metrics` endpoint, compact `/api/summary` JSON for Homepage or Home Assistant, CSV exports for speedtests, incidents, and per-client bandwidth usage, full JSON settings/devices/monitors backup & restore, and Discord/Telegram webhook alerts.
- **Modern Glass UI, Command Palette, PWA & access control**: Crisp Light & Deep Slate Glass themes with ambient mesh canvas, `Ctrl+K` / `Cmd+K` Global Command Palette for instant search and navigation, installable Progressive Web App (PWA) for Android, iOS, and desktop, English and Indonesian switcher (`EN` / `ID`), optional ISP plan target percentage, and optional HTTP Basic Auth.

## Quick Start

1. Clone this repository and enter the directory:
   ```bash
   git clone https://github.com/Pikurii/network-command-center.git
   cd network-command-center
   ```

2. Create `.env` from the template:
   ```bash
   cp .env.example .env
   ```
   Set at minimum `ROUTER_IP` and `TZ` (plus `ONT_IP`, hardware drivers, or Basic Auth if needed).

3. Build and start with Docker Compose:
   ```bash
   docker compose up -d --build
   ```

4. Open the dashboard:
   ```text
   http://<server-ip>:3020
   ```

> `network_mode: host` is enabled in `docker-compose.yml` so the container can read host ARP tables, run `nmap` LAN discovery, send Wake-on-LAN broadcasts, and reach local router/ONT subnets. If you switch to bridge mode with `ports: ["3020:3020"]`, LAN MAC discovery and WoL broadcasts will be scoped to the Docker bridge network.

## Configuration (`.env`)

| Variable | Default | Description |
| --- | --- | --- |
| `APP_TITLE` | `Network Command Center` | Header title |
| `APP_SUBTITLE` | `Homelab` | Subtitle under the title |
| `APP_LANG` | `en` | Default UI language (`en` or `id`) |
| `ISP_NAME` | `My ISP` | Fallback ISP label |
| `PORT` | `3020` | HTTP listening port |
| `TZ` | `UTC` | Container timezone (e.g. `Asia/Jakarta`) |
| `DASHBOARD_AUTH_USER` / `PASS` | *(empty)* | Enables HTTP Basic Auth across UI and API (except `/api/health`) |
| `ROUTER_NAME` / `ROUTER_IP` | `Primary Router` / `192.168.1.1` | Primary gateway label and IPv4 address |
| `ONT_NAME` / `ONT_IP` | `Modem / ONT` / *(empty)* | Optional modem/ONT IP; leave empty for 2-layer mode |
| `INTERNET_IP` / `INTERNET_BACKUP_IP` | `1.1.1.1` / `8.8.8.8` | Primary and backup internet ping targets |
| `DNS_CHECK_NAME` / `DNS_CHECK_IP` | `Local DNS` / *(empty)* | Optional local DNS server (AdGuard Home / Pi-hole) |
| `LAN_SUBNET` | *(auto from `ROUTER_IP`)* | CIDR subnet scanned by `nmap` (e.g. `192.168.1.0/24`) |
| `ENABLE_LAN_SCAN` | `true` | Enable or disable background LAN device discovery |
| `ROUTER_DRIVER` | `none` | Optional router adapter: `none` or `tenda_ax` |
| `ROUTER_USER` / `ROUTER_PASS` | `admin` / *(empty)* | Router credentials when `ROUTER_DRIVER` is enabled |
| `ONT_DRIVER` | `none` | Optional ONT adapter: `none` or `huawei_eg8145v5` |
| `ONT_USER` / `ONT_PASS` | *(empty)* | ONT credentials when `ONT_DRIVER` is enabled |
| `ADGUARD_URL` | *(empty)* | Optional AdGuard Home base URL (e.g. `http://192.168.1.2`) to enable Parental & DNS Controls |
| `ADGUARD_USER` / `ADGUARD_PASS` | *(empty)* | AdGuard Home web admin credentials |
| `QUICK_LINKS` | *(auto)* | Optional JSON array of sidebar links `[{"label":"...","url":"..."}]` |
| `SPEEDTEST_ENGINE` | `ookla_fallback` | Scheduled speedtest engine (`ookla_fallback` or `cloudflare`) |
| `PING_RETENTION_DAYS` | `30` | Days of ping samples kept in SQLite |

## Homelab Integrations

### Prometheus / Grafana

Scrape `http://<server-ip>:3020/metrics`:

```yaml
scrape_configs:
  - job_name: network-command-center
    scrape_interval: 30s
    static_configs:
      - targets: ["192.168.1.10:3020"]
```

Exported gauges include `ncc_ping_latency_ms`, `ncc_ping_packet_loss_percent`, `ncc_sla_uptime_percent`, `ncc_speedtest_download_mbps`, `ncc_speedtest_upload_mbps`, `ncc_devices_online`, `ncc_router_wan_mbps`, `ncc_ont_rx_power_dbm`, `ncc_ont_temperature_celsius`, and `ncc_monitor_up`.

### Homepage (`services.yaml` customapi widget)

```yaml
- Network Command Center:
    href: http://192.168.1.10:3020
    description: Network & SLA Telemetry
    widget:
      type: customapi
      url: http://192.168.1.10:3020/api/summary
      mappings:
        - field: ping_internet_ms
          label: Ping
          format: float
          suffix: " ms"
        - field: sla_24h_pct
          label: SLA 24h
          format: float
          suffix: "%"
        - field: download_mbps
          label: Download
          format: float
          suffix: " Mbps"
        - field: devices_online
          label: Online
          format: number
```

### Browser Extension Companion (Manifest V3)

Monitor live ping in your browser toolbar badge, receive desktop outage alerts, wake pinned LAN devices via WoL, and inspect uptime monitors with the companion extension: [network-command-center-extension](https://github.com/Pikurii/network-command-center-extension).

### Native Android App

Monitor your network on Android with Dual-URL LAN/Remote auto-routing, background outage & unknown-device alerts, 4x2 homescreen widget, 1-tap Wake-on-LAN, and router MAC blocking: [network-command-center-android](https://github.com/Pikurii/network-command-center-android).

[![Download Android APK](https://img.shields.io/badge/Download-Android_APK-16a34a?style=for-the-badge&logo=android&logoColor=white)](https://github.com/Pikurii/network-command-center-android/releases/latest/download/NetworkCommandCenter-android.apk) [![Latest Release](https://img.shields.io/github/v/release/Pikurii/network-command-center-android?style=for-the-badge&label=Release&color=1f2937)](https://github.com/Pikurii/network-command-center-android/releases/latest)

### Install as Mobile App (PWA)

Network Command Center includes a Web App Manifest (`/manifest.json`), service worker (`/sw.js`), and standalone icons so it can be pinned as a mobile app on Android, iOS, and iPadOS:

- **Android (Chrome)**: Open the dashboard URL, tap the browser menu, and select **Install app** (or **Add to Home screen**).
- **iOS / iPadOS (Safari)**: Open the dashboard URL, tap **Share**, and select **Add to Home Screen**.
- **Full standalone mode & remote access**: Chromium on Android requires **HTTPS** to trigger the native standalone PWA installer (plain LAN HTTP creates a standard shortcut). Expose the dashboard through a reverse proxy or Cloudflare Tunnel with HTTPS, and enable `DASHBOARD_AUTH_USER` / `DASHBOARD_AUTH_PASS` (or Cloudflare Access / Authelia) before exposing it outside your LAN.

## Project Structure

```text
.
├── app/
│   ├── adapters/
│   │   ├── base.py            # RouterAdapter / OntAdapter interfaces and Null adapters
│   │   ├── router_tenda.py    # Tenda AX adapter (session cache, QoS, MAC blacklist)
│   │   ├── ont_huawei.py      # Huawei EG8145V5 GPON optical & monthly quota adapter
│   │   └── dns_adguard.py     # Optional AdGuard Home parental & DNS blocking adapter
│   ├── static/
│   │   ├── index.html         # Single-file Crisp Light & Deep Slate Glass UI
│   │   └── qr.js              # Offline pure-JS QR Code SVG generator for Wi-Fi sharing
│   ├── config.py              # Environment configuration loader
│   ├── db.py                  # SQLite schema, migrations, SLA, usage & incident aggregation
│   ├── main.py                # FastAPI routes, Basic Auth middleware, backup/restore, tasks
│   └── monitor.py             # Ping, 3-mode speedtest, LAN scan, WoL, uptime & byte tracking
├── .env.example               # Safe configuration template
├── Dockerfile                 # Multi-arch Python 3.12 + Ookla CLI image (amd64/arm64/armhf)
├── docker-compose.yml         # Host-network Compose setup
├── requirements.txt           # Python dependencies
└── LICENSE                    # MIT License
```

## Adding a Router or ONT Adapter

1. Create a module under `app/adapters/` inheriting from `RouterAdapter` or `OntAdapter` in `app/adapters/base.py`.
2. Implement `poll()`, `reboot()`, and optionally `supports_blacklist = True` (`set_blacklist`) or `supports_qos = True` (`set_qos_limit`).
3. Register the driver identifier inside `create_router_adapter()` or `create_ont_adapter()` in `app/adapters/__init__.py`.
4. Set `ROUTER_DRIVER` or `ONT_DRIVER` in `.env`.

## API Reference

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Container healthcheck (bypasses Basic Auth) |
| `GET` | `/api/config` | Public branding, language default, and enabled capabilities |
| `GET` | `/api/overview` | Live topology, telemetry, SLA, incidents, speed summary, monitors |
| `GET` | `/api/summary` | Compact flat JSON for Homepage / Home Assistant widgets |
| `GET` | `/metrics` | Prometheus exposition format metrics |
| `GET` | `/api/charts?hours=24` | Historical speedtest and multi-layer ping series |
| `GET` | `/api/devices` | LAN/Wi-Fi inventory with Trusted MAC, pin state, QoS limits, usage & RSSI metadata |
| `POST` | `/api/devices/{mac}/pin` | Pin or unpin a device for the companion browser extension |
| `POST` | `/api/devices/{mac}/qos` | Set or clear per-client download/upload speed limits in KB/s (when supported by router adapter) |
| `POST` | `/api/devices/{mac}/block` | Block or unblock a client MAC on the router (when supported by the active router adapter) |
| `POST` | `/api/devices/{mac}/wol` | Send a Wake-on-LAN magic packet to a device |
| `GET` | `/api/adguard/status` | Live AdGuard Home protection state, 24h DNS stats, blocked services, and custom rules |
| `POST` | `/api/adguard/protection` | Enable or pause global AdGuard Home DNS protection |
| `POST` | `/api/adguard/services` | Update one-click blocked services list in AdGuard Home |
| `POST` | `/api/adguard/rules` | Save custom domain blocklist rules in AdGuard Home |
| `POST` | `/api/speedtest/run` | Start a live streaming speedtest (`cloudflare` or `ookla`) |
| `GET` | `/api/speedtest/live` | Real-time speedtest progress, curves, bufferbloat, and quality grades |
| `GET` | `/api/speedtest/servers` | Cached list of nearest Ookla servers |
| `GET` | `/api/speedtest/local/ping` | Self-hosted LAN/Wi-Fi latency probe |
| `GET` | `/api/speedtest/local/down` | Self-hosted LAN/Wi-Fi download stream |
| `POST` | `/api/speedtest/local/up` | Self-hosted LAN/Wi-Fi upload sink |
| `GET/POST` | `/api/monitors` | List or create HTTP, ICMP Ping, or TCP Port monitors |
| `PUT/DELETE` | `/api/monitors/{id}` | Edit or remove a monitor |
| `POST` | `/api/diagnose` | Multi-layer connectivity, DNS, and gateway diagnostics |
| `GET` | `/api/isp-report` | Plain-text ISP incident summary |
| `GET` | `/api/backup` | Export settings, device metadata, and uptime monitors as JSON |
| `POST` | `/api/restore` | Restore settings, device metadata, and uptime monitors from a JSON backup |
| `GET` | `/api/export/speedtests.csv` | Download speedtest history as CSV |
| `GET` | `/api/export/incidents.csv` | Download 30-day incident log as CSV |
| `GET` | `/api/export/devices-usage.csv` | Download per-client daily and total bandwidth usage ranking as CSV |

## Security Notes

- Keep `.env` out of Git (excluded by `.gitignore`).
- Enable `DASHBOARD_AUTH_USER` and `DASHBOARD_AUTH_PASS` (or put the app behind Cloudflare Access / Authelia) if accessible outside your LAN.

## License

MIT License. See [LICENSE](LICENSE).
