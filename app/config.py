import json
import os
from dataclasses import dataclass, field
from typing import List


def _env_str(key: str, default: str = "") -> str:
    val = os.getenv(key)
    return default if val is None else val.strip()


def _env_int(key: str, default: int) -> int:
    try:
        return int(os.getenv(key, str(default)).strip())
    except Exception:
        return default


def _env_bool(key: str, default: bool = False) -> bool:
    val = os.getenv(key)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _parse_quick_links(raw: str, router_ip: str, ont_ip: str, dns_ip: str) -> List[dict]:
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [
                    {"label": str(x.get("label", "Link")), "url": str(x.get("url", "#"))}
                    for x in parsed
                    if isinstance(x, dict) and x.get("url")
                ]
        except Exception:
            pass
    links = []
    if router_ip:
        links.append({"label": "Router", "url": f"http://{router_ip}"})
    if ont_ip:
        links.append({"label": "Modem ONT", "url": f"http://{ont_ip}"})
    if dns_ip:
        links.append({"label": "DNS", "url": f"http://{dns_ip}"})
    return links


@dataclass
class AppConfig:
    app_title: str = "Network Command Center"
    app_subtitle: str = "Homelab"
    isp_name: str = "ISP"
    port: int = 3020
    data_dir: str = "/app/data"
    db_path: str = "/app/data/network.db"

    # Optional Basic Auth for protecting dashboard & reboot/settings actions
    auth_user: str = ""
    auth_pass: str = ""

    # 3-Layer Ping Targets
    router_name: str = "Primary Router"
    router_ip: str = "192.168.1.1"
    ont_name: str = "Modem / ONT"
    ont_ip: str = ""  # Leave empty if single-device router/ONT setup
    internet_ip: str = "1.1.1.1"
    internet_backup_ip: str = "8.8.8.8"
    internet_name: str = "Cloudflare DNS"

    # Local DNS & LAN Scan Subnet
    dns_check_name: str = "Local DNS"
    dns_check_ip: str = ""  # e.g., AdGuard Home / Pi-hole IP; falls back to router_ip
    lan_subnet: str = "192.168.1.0/24"
    enable_lan_scan: bool = True

    # Modular Hardware Drivers
    # Supported router drivers: none, tenda_ax
    router_driver: str = "none"
    router_user: str = "admin"
    router_pass: str = ""

    # Supported ONT drivers: none, huawei_eg8145v5
    ont_driver: str = "none"
    ont_user: str = ""
    ont_pass: str = ""

    # Optional AdGuard Home DNS & Parental Controls integration
    adguard_url: str = ""
    adguard_user: str = ""
    adguard_pass: str = ""

    # Retention & Polling
    ping_retention_days: int = 30
    telemetry_poll_sec: int = 10
    device_scan_sec: int = 120
    speedtest_engine: str = "ookla_fallback"  # ookla_fallback, cloudflare, or ookla
    app_lang: str = "en"  # en or id

    # Quick launch links
    quick_links: List[dict] = field(default_factory=list)


def load_config() -> AppConfig:
    data_dir = _env_str("DATA_DIR", "/app/data")
    router_ip = _env_str("ROUTER_IP", "192.168.1.1")
    ont_ip = _env_str("ONT_IP", "")
    dns_ip = _env_str("DNS_CHECK_IP", "")

    # Auto-derive subnet from router_ip if LAN_SUBNET not explicitly set
    default_subnet = ""
    if router_ip and len(router_ip.split(".")) == 4:
        parts = router_ip.split(".")
        default_subnet = f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    lan_subnet = _env_str("LAN_SUBNET", default_subnet or "192.168.1.0/24")

    return AppConfig(
        app_title=_env_str("APP_TITLE", "Network Command Center"),
        app_subtitle=_env_str("APP_SUBTITLE", "Homelab"),
        isp_name=_env_str("ISP_NAME", "My ISP"),
        port=_env_int("PORT", 3020),
        data_dir=data_dir,
        db_path=os.path.join(data_dir, "network.db"),
        auth_user=_env_str("DASHBOARD_AUTH_USER", ""),
        auth_pass=_env_str("DASHBOARD_AUTH_PASS", ""),
        router_name=_env_str("ROUTER_NAME", "Primary Router"),
        router_ip=router_ip,
        ont_name=_env_str("ONT_NAME", "Modem / ONT"),
        ont_ip=ont_ip,
        internet_ip=_env_str("INTERNET_IP", "1.1.1.1"),
        internet_backup_ip=_env_str("INTERNET_BACKUP_IP", "8.8.8.8"),
        internet_name=_env_str("INTERNET_NAME", "Cloudflare DNS"),
        dns_check_name=_env_str("DNS_CHECK_NAME", "Local DNS"),
        dns_check_ip=dns_ip,
        lan_subnet=lan_subnet,
        enable_lan_scan=_env_bool("ENABLE_LAN_SCAN", True),
        router_driver=_env_str("ROUTER_DRIVER", "none").lower(),
        router_user=_env_str("ROUTER_USER", "admin"),
        router_pass=_env_str("ROUTER_PASS", ""),
        ont_driver=_env_str("ONT_DRIVER", "none").lower(),
        ont_user=_env_str("ONT_USER", ""),
        ont_pass=_env_str("ONT_PASS", ""),
        adguard_url=_env_str("ADGUARD_URL", ""),
        adguard_user=_env_str("ADGUARD_USER", ""),
        adguard_pass=_env_str("ADGUARD_PASS", ""),
        ping_retention_days=max(7, _env_int("PING_RETENTION_DAYS", 30)),
        telemetry_poll_sec=max(5, _env_int("TELEMETRY_POLL_SEC", 10)),
        device_scan_sec=max(30, _env_int("DEVICE_SCAN_SEC", 120)),
        speedtest_engine=_env_str("SPEEDTEST_ENGINE", "ookla_fallback").lower(),
        app_lang=_env_str("APP_LANG", "en").lower() if _env_str("APP_LANG", "en").lower() in ("en", "id") else "en",
        quick_links=_parse_quick_links(_env_str("QUICK_LINKS", ""), router_ip, ont_ip, dns_ip),
    )


DEFAULT_SETTINGS = {
    "speedtest_interval_min": "30",
    "scheduled_speedtest_engine": "ookla_fallback",
    "ping_interval_sec": "15",
    "ping_alert_ms": "100",
    "speed_drop_pct": "50",
    "isp_plan_dl_mbps": "",
    "isp_plan_ul_mbps": "",
    "fup_quota_gb": "",
    "fup_alert_pct": "80",
    "discord_enabled": "false",
    "discord_webhook": "",
    "telegram_enabled": "false",
    "telegram_bot_token": "",
    "telegram_chat_id": "",
    "alert_on_new_device": "true",
    "alert_on_service_down": "true",
}
