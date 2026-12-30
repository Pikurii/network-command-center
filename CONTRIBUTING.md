# Contributing to Network Command Center

Contributions are welcome, especially new hardware telemetry adapters (OpenWrt, MikroTik, UniFi, ZTE, FiberHome, Nokia ONT) and bug fixes.

## Local Development Setup

1. Clone the repository and copy `.env.example`:
   ```bash
   git clone https://github.com/Pikurii/network-command-center.git
   cd network-command-center
   cp .env.example .env
   ```

2. Install Python dependencies (Python 3.12+ recommended):
   ```bash
   pip install -r requirements.txt
   ```

3. Run locally with a temporary data directory:
   ```bash
   DATA_DIR=./data uvicorn app.main:app --reload --port 3020
   ```

## Adding a Hardware Adapter

Hardware integrations live in `app/adapters/` and stay completely optional so the app continues to work out of the box when `ROUTER_DRIVER=none` or `ONT_DRIVER=none`.

1. Create a new file under `app/adapters/` (for example `router_openwrt.py` or `ont_zte.py`).
2. Subclass `RouterAdapter` or `OntAdapter` from `app/adapters/base.py`.
3. Implement `poll()` returning the expected telemetry dictionary and `reboot()` returning `(success: bool, message: str)`.
4. Register your driver name in `create_router_adapter()` or `create_ont_adapter()` inside `app/adapters/__init__.py`.
5. Document the new driver key in `.env.example` and `README.md`.

## Pull Request Checklist

- Never commit real credentials, `.env`, SQLite `.db` files, or personal LAN/public IPs.
- Keep UI labels clean and free of decorative emojis.
- Run a quick compile check before opening a PR:
  ```bash
  python -m compileall -q app
  ```
- Open a pull request against `main` describing what changed and how you tested it.
