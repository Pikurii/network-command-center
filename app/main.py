import asyncio
import base64
import csv
import io
import os
import secrets
import time
from datetime import datetime
from typing import Dict

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.config import DEFAULT_SETTINGS, load_config
from app.db import Database, now_iso
from app.monitor import NetworkMonitorService

cfg = load_config()
db = Database(cfg)
svc = NetworkMonitorService(cfg, db)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

app = FastAPI(title=cfg.app_title)


# --- Optional HTTP Basic Auth Middleware (active only when DASHBOARD_AUTH_USER & PASS are set) ---
@app.middleware("http")
async def basic_auth_middleware(request: Request, call_next):
    public_paths = ("/api/health", "/manifest.json", "/sw.js")
    if (
        cfg.auth_user
        and cfg.auth_pass
        and request.url.path not in public_paths
        and not request.url.path.startswith("/static/icons/")
    ):
        auth = request.headers.get("Authorization", "")
        ok = False
        if auth.startswith("Basic "):
            try:
                decoded = base64.b64decode(auth[6:]).decode("utf-8")
                user, _, pwd = decoded.partition(":")
                ok = secrets.compare_digest(user, cfg.auth_user) and secrets.compare_digest(pwd, cfg.auth_pass)
            except Exception:
                ok = False
        if not ok:
            return Response(
                content="Authentication required",
                status_code=401,
                headers={"WWW-Authenticate": f'Basic realm="{cfg.app_title}"'},
            )
    return await call_next(request)


# --- Background Loops ---
async def ping_loop():
    await asyncio.sleep(2)
    while True:
        settings = db.get_settings()
        interval = max(5, int(settings.get("ping_interval_sec", "15")))
        threshold = float(settings.get("ping_alert_ms", "100"))

        router_ms, router_loss = await asyncio.to_thread(svc.ping_host, cfg.router_ip)
        if cfg.ont_ip:
            ont_ms, ont_loss = await asyncio.to_thread(svc.ping_host, cfg.ont_ip)
        else:
            ont_ms, ont_loss = None, 0.0
        inet_ms, inet_loss = await asyncio.to_thread(svc.ping_host, cfg.internet_ip)

        with db.connect() as conn:
            conn.execute(
                "INSERT INTO pings (ts, tenda_ms, ont_ms, internet_ms, tenda_loss, ont_loss, internet_loss) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (now_iso(), router_ms, ont_ms, inet_ms, router_loss, ont_loss, inet_loss),
            )
            conn.execute(
                "DELETE FROM pings WHERE ts < datetime('now', 'localtime', ?)",
                (f"-{cfg.ping_retention_days} days",),
            )

        severity, title, msg = svc.evaluate_diagnosis(
            router_ms, router_loss, ont_ms, ont_loss, inet_ms, inet_loss, threshold
        )
        if severity in ("CRITICAL", "WARNING"):
            await asyncio.to_thread(svc.trigger_alert, f"PING_{severity}", severity, title, msg, 300)
        elif severity == "OK" and svc.last_diagnosis_state in ("CRITICAL", "WARNING"):
            await asyncio.to_thread(svc.trigger_alert, "PING_RECOVERED", "OK", "Jaringan Kembali Normal", msg, 60)
        svc.last_diagnosis_state = severity
        await asyncio.sleep(interval)


async def telemetry_loop():
    await asyncio.sleep(1)
    tick = 0
    while True:
        await asyncio.to_thread(svc.poll_router_sync)
        if tick % 3 == 0:
            await asyncio.to_thread(svc.poll_wan_ip_sync)
            await asyncio.to_thread(svc.poll_ont_sync)
        tick += 1
        await asyncio.sleep(cfg.telemetry_poll_sec)


async def speedtest_loop():
    await asyncio.sleep(5)
    with db.connect() as conn:
        cnt = conn.execute("SELECT COUNT(*) as c FROM speedtests").fetchone()["c"]
    if cnt == 0:
        settings = db.get_settings()
        eng = settings.get("scheduled_speedtest_engine", cfg.speedtest_engine)
        await asyncio.to_thread(svc.run_speedtest_sync, None, eng)
    while True:
        settings = db.get_settings()
        interval_min = max(10, int(settings.get("speedtest_interval_min", "30")))
        await asyncio.sleep(interval_min * 60)
        settings = db.get_settings()
        eng = settings.get("scheduled_speedtest_engine", cfg.speedtest_engine)
        await asyncio.to_thread(svc.run_speedtest_sync, None, eng)


async def device_scan_loop():
    await asyncio.sleep(3)
    while True:
        await asyncio.to_thread(svc.scan_devices_sync)
        await asyncio.sleep(cfg.device_scan_sec)


async def custom_monitors_loop():
    await asyncio.sleep(6)
    while True:
        await asyncio.to_thread(svc.check_all_monitors_sync)
        await asyncio.sleep(30)


@app.on_event("startup")
async def startup_event():
    db.init()
    asyncio.create_task(ping_loop())
    asyncio.create_task(telemetry_loop())
    asyncio.create_task(speedtest_loop())
    asyncio.create_task(device_scan_loop())
    asyncio.create_task(custom_monitors_loop())


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def index():
    return FileResponse(
        os.path.join(STATIC_DIR, "index.html"),
        headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
    )


@app.get("/manifest.json")
def pwa_manifest():
    return FileResponse(
        os.path.join(STATIC_DIR, "manifest.json"),
        media_type="application/manifest+json",
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/sw.js")
def pwa_service_worker():
    return FileResponse(
        os.path.join(STATIC_DIR, "sw.js"),
        media_type="application/javascript",
        headers={"Cache-Control": "no-cache, no-store, must-revalidate", "Service-Worker-Allowed": "/"},
    )


@app.get("/api/health")
def api_health():
    return {"status": "ok", "uptime_sec": int(time.time() - svc.start_ts)}


@app.get("/api/config")
def api_config():
    return {
        "app_title": cfg.app_title,
        "app_subtitle": cfg.app_subtitle,
        "isp_name": cfg.isp_name,
        "router_name": cfg.router_name,
        "router_ip": cfg.router_ip,
        "ont_name": cfg.ont_name,
        "ont_ip": cfg.ont_ip,
        "internet_name": cfg.internet_name,
        "internet_ip": cfg.internet_ip,
        "dns_check_name": cfg.dns_check_name,
        "dns_check_ip": cfg.dns_check_ip or cfg.router_ip,
        "has_router_driver": cfg.router_driver != "none",
        "router_driver": cfg.router_driver,
        "supports_blacklist": bool(getattr(svc.router_adapter, "supports_blacklist", False)),
        "supports_qos": bool(getattr(svc.router_adapter, "supports_qos", False)),
        "has_ont_driver": cfg.ont_driver != "none",
        "ont_driver": cfg.ont_driver,
        "has_ont_layer": bool(cfg.ont_ip),
        "has_adguard": svc.adguard_adapter.enabled,
        "enable_lan_scan": cfg.enable_lan_scan,
        "app_lang": cfg.app_lang,
        "quick_links": cfg.quick_links,
    }


@app.get("/api/overview")
def api_overview():
    settings = db.get_settings()
    threshold = float(settings.get("ping_alert_ms", "100"))

    with db.connect() as conn:
        latest_ping = conn.execute("SELECT * FROM pings ORDER BY id DESC LIMIT 1").fetchone()
        latest_speed = conn.execute("SELECT * FROM speedtests ORDER BY id DESC LIMIT 1").fetchone()
        avg_24h = conn.execute(
            "SELECT AVG(download_mbps) as dl, AVG(upload_mbps) as ul, AVG(ping_ms) as ping, COUNT(*) as cnt FROM speedtests WHERE ts >= datetime('now', 'localtime', '-24 hours')"
        ).fetchone()
        avg_7d = conn.execute(
            "SELECT AVG(download_mbps) as dl, AVG(upload_mbps) as ul, AVG(ping_ms) as ping, COUNT(*) as cnt FROM speedtests WHERE ts >= datetime('now', 'localtime', '-7 days')"
        ).fetchone()
        dev_counts = conn.execute(
            """
            SELECT SUM(is_online) as online_cnt,
                   SUM(CASE WHEN is_online=1 AND connect_type='5G' THEN 1 ELSE 0 END) as cnt_5g,
                   SUM(CASE WHEN is_online=1 AND connect_type='2.4G' THEN 1 ELSE 0 END) as cnt_24g,
                   SUM(CASE WHEN is_online=1 AND (connect_type IS NULL OR connect_type NOT IN ('5G','2.4G')) THEN 1 ELSE 0 END) as cnt_lan,
                   SUM(CASE WHEN is_online=1 AND is_known=0 THEN 1 ELSE 0 END) as unknown_online,
                   SUM(CASE WHEN is_known=1 THEN 1 ELSE 0 END) as trusted_total,
                   COUNT(*) as total_cnt
            FROM devices
            """
        ).fetchone()
        alerts = conn.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT 20").fetchall()
        mkey = datetime.now().strftime("%Y-%m")
        usage_row = conn.execute("SELECT * FROM monthly_usage WHERE month_key = ?", (mkey,)).fetchone()
        usage_history = conn.execute("SELECT month_key, dl_bytes, ul_bytes, reboots FROM monthly_usage ORDER BY month_key DESC LIMIT 6").fetchall()
        uptime_24h = db.compute_uptime_24h(conn)
        incidents_24h = db.compute_incidents(conn, hours=24, limit=12)
        monitors = [dict(r) for r in conn.execute("SELECT * FROM monitors ORDER BY id ASC").fetchall()]

    if latest_ping:
        sev, diag_title, diag_msg = svc.evaluate_diagnosis(
            latest_ping["tenda_ms"], latest_ping["tenda_loss"],
            latest_ping["ont_ms"], latest_ping["ont_loss"],
            latest_ping["internet_ms"], latest_ping["internet_loss"], threshold,
        )
        ping_data = dict(latest_ping)
    else:
        sev, diag_title, diag_msg = "INFO", "Memulai Pemantauan...", "Mengambil sampel ping pertama."
        ping_data = None

    trend_pct = None
    if latest_speed and avg_24h and avg_24h["dl"]:
        trend_pct = round(((latest_speed["download_mbps"] - avg_24h["dl"]) / avg_24h["dl"]) * 100, 1)

    return {
        "diagnosis": {"severity": sev, "title": diag_title, "message": diag_msg},
        "ping": ping_data,
        "telemetry": {
            "tenda": svc.live_telemetry["router"],  # backwards-compatible alias
            "router": svc.live_telemetry["router"],
            "wan": svc.live_telemetry["wan"],
            "ont": svc.live_telemetry["ont"],
        },
        "wan_history": list(svc.wan_history),
        "uptime_24h": uptime_24h,
        "incidents_24h": incidents_24h,
        "monitors": monitors,
        "server_uptime_sec": int(time.time() - svc.start_ts),
        "latest_speed": dict(latest_speed) if latest_speed else None,
        "avg_24h": {
            "download_mbps": round(avg_24h["dl"], 2) if avg_24h and avg_24h["dl"] else None,
            "upload_mbps": round(avg_24h["ul"], 2) if avg_24h and avg_24h["ul"] else None,
            "ping_ms": round(avg_24h["ping"], 2) if avg_24h and avg_24h["ping"] else None,
            "count": avg_24h["cnt"] if avg_24h else 0,
        },
        "avg_7d": {
            "download_mbps": round(avg_7d["dl"], 2) if avg_7d and avg_7d["dl"] else None,
            "upload_mbps": round(avg_7d["ul"], 2) if avg_7d and avg_7d["ul"] else None,
            "ping_ms": round(avg_7d["ping"], 2) if avg_7d and avg_7d["ping"] else None,
            "count": avg_7d["cnt"] if avg_7d else 0,
        },
        "trend_pct": trend_pct,
        "devices": {
            "online": dev_counts["online_cnt"] or 0 if dev_counts else 0,
            "cnt_5g": dev_counts["cnt_5g"] or 0 if dev_counts else 0,
            "cnt_24g": dev_counts["cnt_24g"] or 0 if dev_counts else 0,
            "cnt_lan": dev_counts["cnt_lan"] or 0 if dev_counts else 0,
            "unknown_online": dev_counts["unknown_online"] or 0 if dev_counts else 0,
            "trusted_total": dev_counts["trusted_total"] or 0 if dev_counts else 0,
            "total": dev_counts["total_cnt"] or 0 if dev_counts else 0,
        },
        "alerts": [dict(a) for a in alerts],
        "monthly_usage": dict(usage_row) if usage_row else {"month_key": mkey, "dl_bytes": 0, "ul_bytes": 0, "reboots": 0},
        "usage_history": [dict(u) for u in usage_history],
        "fup_quota": (lambda u_row: {
            "quota_gb": float(settings["fup_quota_gb"]) if str(settings.get("fup_quota_gb", "")).replace(".", "", 1).isdigit() and float(settings["fup_quota_gb"]) > 0 else None,
            "alert_pct": float(settings.get("fup_alert_pct", "80") or 80),
            "used_gb": round(((int(u_row["dl_bytes"] or 0) + int(u_row["ul_bytes"] or 0)) / (1024 ** 3)), 2) if u_row else 0.0,
        })(usage_row),
        "isp_plan": {
            "dl_mbps": float(settings["isp_plan_dl_mbps"]) if str(settings.get("isp_plan_dl_mbps", "")).replace(".", "", 1).isdigit() and float(settings["isp_plan_dl_mbps"]) > 0 else None,
            "ul_mbps": float(settings["isp_plan_ul_mbps"]) if str(settings.get("isp_plan_ul_mbps", "")).replace(".", "", 1).isdigit() and float(settings["isp_plan_ul_mbps"]) > 0 else None,
        },
        "is_speedtest_running": svc.is_speedtest_running,
        "is_scan_running": svc.is_scan_running,
    }


@app.get("/api/charts")
def api_charts(hours: int = 24):
    hours = max(1, min(720, hours))
    with db.connect() as conn:
        speeds = conn.execute(
            "SELECT ts, download_mbps, upload_mbps, ping_ms FROM speedtests WHERE ts >= datetime('now', 'localtime', ?) ORDER BY id ASC",
            (f"-{hours} hours",),
        ).fetchall()
        pings = conn.execute(
            "SELECT ts, tenda_ms, ont_ms, internet_ms FROM pings WHERE ts >= datetime('now', 'localtime', ?) ORDER BY id DESC LIMIT 120",
            (f"-{hours} hours",),
        ).fetchall()
    return {"speedtests": [dict(s) for s in speeds], "pings": [dict(p) for p in reversed(pings)]}


# --- Devices ---
@app.get("/api/devices")
def api_devices():
    rtr = svc.live_telemetry.get("router", {})
    bl_entries = rtr.get("blacklist") if isinstance(rtr.get("blacklist"), list) else []
    bl_map = {str(b.get("mac", "")).upper(): (b.get("hostname") or "").strip() for b in bl_entries if b.get("mac")}
    protected = svc.get_protected_macs()
    with db.connect() as conn:
        rows = conn.execute("SELECT * FROM devices ORDER BY is_pinned DESC, is_online DESC, down_kbps DESC, ip ASC").fetchall()
    devices = []
    seen_macs = set()
    for r in rows:
        d = dict(r)
        m = (d.get("mac") or "").upper()
        seen_macs.add(m)
        d["is_blocked"] = m in bl_map
        d["is_protected"] = m in protected
        devices.append(d)
    for m, hname in bl_map.items():
        if m not in seen_macs:
            devices.append({
                "mac": m,
                "ip": "-",
                "hostname": hname or m,
                "vendor": "",
                "custom_name": "",
                "connect_type": "LAN",
                "rssi": "",
                "link_rate": 0,
                "down_kbps": 0,
                "up_kbps": 0,
                "first_seen": "",
                "last_seen": "",
                "is_online": 0,
                "is_known": 0,
                "is_pinned": 0,
                "is_blocked": True,
                "is_protected": False,
            })
    return {
        "devices": devices,
        "is_scan_running": svc.is_scan_running,
        "supports_blacklist": bool(getattr(svc.router_adapter, "supports_blacklist", False)),
        "blocked_count": len(bl_map),
    }


class RenameDeviceReq(BaseModel):
    custom_name: str


@app.post("/api/devices/{mac}/rename")
def api_rename_device(mac: str, req: RenameDeviceReq):
    with db.connect() as conn:
        conn.execute("UPDATE devices SET custom_name = ?, is_known = 1 WHERE mac = ?", (req.custom_name.strip(), mac.upper()))
    return {"status": "ok"}


class TrustDeviceReq(BaseModel):
    is_known: bool


@app.post("/api/devices/{mac}/trust")
def api_trust_device(mac: str, req: TrustDeviceReq):
    with db.connect() as conn:
        conn.execute("UPDATE devices SET is_known = ? WHERE mac = ?", (1 if req.is_known else 0, mac.upper()))
    return {"status": "ok", "is_known": req.is_known}


class PinDeviceReq(BaseModel):
    is_pinned: bool


@app.post("/api/devices/{mac}/pin")
def api_pin_device(mac: str, req: PinDeviceReq):
    with db.connect() as conn:
        conn.execute("UPDATE devices SET is_pinned = ? WHERE mac = ?", (1 if req.is_pinned else 0, mac.upper()))
    return {"status": "ok", "is_pinned": req.is_pinned}


@app.post("/api/devices/{mac}/wol")
async def api_wol_device(mac: str):
    ok, msg = await asyncio.to_thread(svc.send_wol, mac)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"status": "ok", "message": msg}


class BlockDeviceReq(BaseModel):
    blocked: bool


@app.post("/api/devices/{mac}/block")
async def api_block_device(mac: str, req: BlockDeviceReq):
    ok, msg = await asyncio.to_thread(svc.set_device_blocked_sync, mac, req.blocked)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"status": "ok", "blocked": req.blocked, "message": msg}


class QosLimitReq(BaseModel):
    down_kbps: int = 0
    up_kbps: int = 0


@app.post("/api/devices/{mac}/qos")
async def api_qos_device(mac: str, req: QosLimitReq):
    ok, msg = await asyncio.to_thread(svc.set_device_qos_sync, mac, req.down_kbps, req.up_kbps)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"status": "ok", "down_kbps": req.down_kbps, "up_kbps": req.up_kbps, "message": msg}


# --- AdGuard Home DNS & Parental Controls ---
@app.get("/api/adguard/status")
async def api_adguard_status():
    return await asyncio.to_thread(svc.adguard_adapter.get_snapshot)


class AdGuardProtectionReq(BaseModel):
    enabled: bool


@app.post("/api/adguard/protection")
async def api_adguard_protection(req: AdGuardProtectionReq):
    ok, msg = await asyncio.to_thread(svc.adguard_adapter.set_protection, req.enabled)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"status": "ok", "message": msg}


class AdGuardServicesReq(BaseModel):
    ids: list[str]


@app.post("/api/adguard/services")
async def api_adguard_services(req: AdGuardServicesReq):
    ok, msg = await asyncio.to_thread(svc.adguard_adapter.set_blocked_services, req.ids)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"status": "ok", "message": msg}


class AdGuardRulesReq(BaseModel):
    rules: list[str]


@app.post("/api/adguard/rules")
async def api_adguard_rules(req: AdGuardRulesReq):
    ok, msg = await asyncio.to_thread(svc.adguard_adapter.set_user_rules, req.rules)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"status": "ok", "message": msg}


# --- JSON Backup & Restore + Per-Client Usage CSV ---
@app.get("/api/backup")
def api_export_backup():
    with db.connect() as conn:
        settings_rows = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings").fetchall()}
        devices_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT mac, custom_name, is_known, is_pinned FROM devices WHERE custom_name != '' OR is_pinned = 1 OR is_known = 1"
            ).fetchall()
        ]
        monitors_rows = [
            dict(r)
            for r in conn.execute("SELECT name, monitor_type, target, enabled FROM monitors ORDER BY id ASC").fetchall()
        ]
    payload = {
        "schema": "network-command-center-backup-v1",
        "exported_at": now_iso(),
        "settings": settings_rows,
        "devices": devices_rows,
        "monitors": monitors_rows,
    }
    import json as _json
    return Response(
        content=_json.dumps(payload, indent=2),
        media_type="application/json",
        headers={"Content-Disposition": "attachment; filename=ncc-backup.json"},
    )


@app.post("/api/restore")
async def api_import_backup(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Format file JSON tidak valid.")
    if not isinstance(body, dict) or body.get("schema") != "network-command-center-backup-v1":
        raise HTTPException(status_code=400, detail="File backup bukan format Network Command Center yang valid.")

    restored_settings = 0
    restored_devices = 0
    restored_monitors = 0
    with db.connect() as conn:
        if isinstance(body.get("settings"), dict):
            for k, v in body["settings"].items():
                if k in DEFAULT_SETTINGS:
                    conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (k, str(v)))
                    restored_settings += 1
        if isinstance(body.get("devices"), list):
            for d in body["devices"]:
                mac = str(d.get("mac", "")).strip().upper()
                if not mac:
                    continue
                exists = conn.execute("SELECT mac FROM devices WHERE mac = ?", (mac,)).fetchone()
                if exists:
                    conn.execute(
                        "UPDATE devices SET custom_name = ?, is_known = ?, is_pinned = ? WHERE mac = ?",
                        (str(d.get("custom_name", "")).strip(), int(bool(d.get("is_known", 1))), int(bool(d.get("is_pinned", 0))), mac),
                    )
                    restored_devices += 1
        if isinstance(body.get("monitors"), list):
            existing_targets = {
                (r["monitor_type"], r["target"])
                for r in conn.execute("SELECT monitor_type, target FROM monitors").fetchall()
            }
            for m in body["monitors"]:
                name = str(m.get("name", "")).strip()
                mtype = str(m.get("monitor_type", "http")).strip().lower()
                target = str(m.get("target", "")).strip()
                if name and target and mtype in ("http", "ping", "tcp") and (mtype, target) not in existing_targets:
                    conn.execute(
                        "INSERT INTO monitors (name, monitor_type, target, enabled, created_at) VALUES (?, ?, ?, ?, ?)",
                        (name, mtype, target, int(bool(m.get("enabled", 1))), now_iso()),
                    )
                    existing_targets.add((mtype, target))
                    restored_monitors += 1
    return {
        "status": "ok",
        "message": f"Restore selesai: {restored_settings} setelan, {restored_devices} perangkat, {restored_monitors} monitor baru.",
    }


@app.get("/api/export/devices-usage.csv")
def api_export_devices_usage_csv():
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT mac, ip, custom_name, hostname, connect_type, daily_dl_bytes, daily_ul_bytes, total_dl_bytes, total_ul_bytes, usage_date FROM devices ORDER BY (daily_dl_bytes + daily_ul_bytes) DESC, (total_dl_bytes + total_ul_bytes) DESC"
        ).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["MAC", "IP", "Device", "Connection", "Daily_DL_MB", "Daily_UL_MB", "Total_DL_MB", "Total_UL_MB", "Usage_Date"])
    for r in rows:
        name = r["custom_name"] or r["hostname"] or r["ip"] or r["mac"]
        w.writerow([
            r["mac"],
            r["ip"],
            name,
            r["connect_type"],
            round((r["daily_dl_bytes"] or 0) / (1024 * 1024), 2),
            round((r["daily_ul_bytes"] or 0) / (1024 * 1024), 2),
            round((r["total_dl_bytes"] or 0) / (1024 * 1024), 2),
            round((r["total_ul_bytes"] or 0) / (1024 * 1024), 2),
            r["usage_date"] or "",
        ])
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=ncc-client-usage.csv"},
    )


@app.post("/api/devices/scan")
async def api_scan_devices():
    if svc.is_scan_running:
        return {"status": "already_running"}
    asyncio.create_task(asyncio.to_thread(svc.scan_devices_sync))
    return {"status": "started"}


# --- Custom Uptime Monitors ---
class CreateMonitorReq(BaseModel):
    name: str
    monitor_type: str = "http"  # "http" or "ping"
    target: str


@app.get("/api/monitors")
def api_list_monitors():
    with db.connect() as conn:
        rows = conn.execute("SELECT * FROM monitors ORDER BY id ASC").fetchall()
    return {"monitors": [dict(r) for r in rows]}


@app.post("/api/monitors")
async def api_create_monitor(req: CreateMonitorReq):
    name = req.name.strip()
    target = req.target.strip()
    mtype = req.monitor_type.strip().lower()
    if not name or not target or mtype not in ("http", "ping", "tcp"):
        raise HTTPException(status_code=400, detail="Nama, tipe (http/ping/tcp), dan target wajib diisi.")
    with db.connect() as conn:
        cur = conn.execute(
            "INSERT INTO monitors (name, monitor_type, target, created_at) VALUES (?, ?, ?, ?)",
            (name, mtype, target, now_iso()),
        )
        mon_id = cur.lastrowid
        mon = dict(conn.execute("SELECT * FROM monitors WHERE id = ?", (mon_id,)).fetchone())
    await asyncio.to_thread(svc.check_single_monitor_sync, mon)
    return {"status": "ok", "id": mon_id}


@app.put("/api/monitors/{mon_id}")
async def api_update_monitor(mon_id: int, req: CreateMonitorReq):
    name = req.name.strip()
    target = req.target.strip()
    mtype = req.monitor_type.strip().lower()
    if not name or not target or mtype not in ("http", "ping", "tcp"):
        raise HTTPException(status_code=400, detail="Nama, tipe (http/ping/tcp), dan target wajib diisi.")
    with db.connect() as conn:
        existing = conn.execute("SELECT id FROM monitors WHERE id = ?", (mon_id,)).fetchone()
        if not existing:
            raise HTTPException(status_code=404, detail="Target monitor tidak ditemukan.")
        conn.execute(
            "UPDATE monitors SET name = ?, monitor_type = ?, target = ? WHERE id = ?",
            (name, mtype, target, mon_id),
        )
        mon = dict(conn.execute("SELECT * FROM monitors WHERE id = ?", (mon_id,)).fetchone())
    await asyncio.to_thread(svc.check_single_monitor_sync, mon)
    return {"status": "ok", "id": mon_id}


@app.delete("/api/monitors/{mon_id}")
def api_delete_monitor(mon_id: int):
    with db.connect() as conn:
        conn.execute("DELETE FROM monitor_checks WHERE monitor_id = ?", (mon_id,))
        conn.execute("DELETE FROM monitors WHERE id = ?", (mon_id,))
    return {"status": "ok"}


# Pre-allocated 1 MB pseudo-random payload for zero-overhead self-hosted LAN/Wi-Fi speedtest
_LOCAL_CHUNK = os.urandom(1024 * 1024)


# --- Speedtest & Settings ---
@app.post("/api/speedtest/run")
async def api_run_speedtest(request: Request):
    if svc.is_speedtest_running:
        return {"status": "already_running"}
    server_id = None
    engine = None
    try:
        raw = await request.body()
        if raw:
            body = await request.json()
            if isinstance(body, dict):
                if body.get("server_id"):
                    server_id = int(body["server_id"])
                if body.get("engine"):
                    engine = str(body["engine"]).strip().lower()
    except Exception:
        server_id = None
    asyncio.create_task(asyncio.to_thread(svc.run_speedtest_sync, server_id, engine))
    return {"status": "started", "server_id": server_id, "engine": engine or cfg.speedtest_engine}


@app.get("/api/speedtest/local/ping")
def api_local_speed_ping():
    return Response(status_code=204, headers={"Cache-Control": "no-store, no-cache, must-revalidate"})


@app.get("/api/speedtest/local/down")
async def api_local_speed_down(bytes_len: int = 25_000_000):
    total = max(1_048_576, min(200_000_000, int(bytes_len)))

    async def _gen():
        rem = total
        while rem > 0:
            n = min(len(_LOCAL_CHUNK), rem)
            yield _LOCAL_CHUNK if n == len(_LOCAL_CHUNK) else _LOCAL_CHUNK[:n]
            rem -= n

    return StreamingResponse(
        _gen(),
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(total),
            "Cache-Control": "no-store, no-cache, must-revalidate",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.post("/api/speedtest/local/up")
async def api_local_speed_up(request: Request):
    received = 0
    async for chunk in request.stream():
        received += len(chunk)
    return {"received_bytes": received}


@app.get("/api/speedtest/live")
def api_speedtest_live():
    live = dict(svc.speedtest_live)
    with db.connect() as conn:
        recent = [
            dict(r)
            for r in conn.execute(
                "SELECT id, ts, download_mbps, upload_mbps, ping_ms, jitter_ms, packet_loss, isp, server_name, result_url, dl_latency_ms, ul_latency_ms, dl_bytes, ul_bytes FROM speedtests ORDER BY id DESC LIMIT 12"
            ).fetchall()
        ]
    # Populate idle display from latest historical test if never run since boot
    if live["phase"] == "idle" and recent:
        last = recent[0]
        live["download_mbps"] = last["download_mbps"]
        live["upload_mbps"] = last["upload_mbps"]
        live["ping_ms"] = last["ping_ms"]
        live["jitter_ms"] = last["jitter_ms"]
        live["packet_loss"] = last["packet_loss"]
        live["dl_latency_ms"] = last["dl_latency_ms"]
        live["ul_latency_ms"] = last["ul_latency_ms"]
        live["dl_bytes"] = last["dl_bytes"] or 0
        live["ul_bytes"] = last["ul_bytes"] or 0
        live["isp"] = last["isp"]
        live["server_name"] = last["server_name"]
        live["result_url"] = last["result_url"] or ""
        live["updated_at"] = last["ts"]

    quality = svc.compute_network_quality(
        live.get("download_mbps"),
        live.get("upload_mbps"),
        live.get("ping_ms"),
        live.get("jitter_ms"),
        live.get("dl_latency_ms"),
        live.get("ul_latency_ms"),
        live.get("packet_loss"),
    )
    settings = db.get_settings()
    isp_plan = {
        "dl_mbps": float(settings["isp_plan_dl_mbps"]) if str(settings.get("isp_plan_dl_mbps", "")).replace(".", "", 1).isdigit() and float(settings["isp_plan_dl_mbps"]) > 0 else None,
        "ul_mbps": float(settings["isp_plan_ul_mbps"]) if str(settings.get("isp_plan_ul_mbps", "")).replace(".", "", 1).isdigit() and float(settings["isp_plan_ul_mbps"]) > 0 else None,
    }
    return {"live": live, "quality": quality, "history": recent, "isp_plan": isp_plan}


@app.get("/api/speedtest/servers")
async def api_speedtest_servers(force: bool = False):
    servers = await asyncio.to_thread(svc.list_speedtest_servers_sync, force)
    return {"servers": servers}


@app.get("/api/settings")
def api_get_settings():
    return db.get_settings()


@app.post("/api/settings")
def api_save_settings(payload: Dict[str, str]):
    with db.connect() as conn:
        for k, v in payload.items():
            if k in DEFAULT_SETTINGS:
                conn.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (k, str(v)))
    return {"status": "ok"}


@app.post("/api/settings/test-notification")
async def api_test_notification():
    sent_d, sent_t = await asyncio.to_thread(
        svc.send_notification_sync,
        f"Test Notifikasi {cfg.app_title}",
        "Koneksi notifikasi berhasil terhubung!",
        "OK",
    )
    if not sent_d and not sent_t:
        raise HTTPException(status_code=400, detail="Belum ada channel notifikasi yang aktif atau Webhook/Token tidak valid.")
    return {"discord": sent_d, "telegram": sent_t}


# --- Diagnose, Actions, ISP Report & CSV Export ---
@app.post("/api/diagnose")
async def api_diagnose():
    await asyncio.to_thread(svc.poll_router_sync)
    return await asyncio.to_thread(svc.run_deep_diagnosis_sync)


@app.post("/api/action/refresh")
async def api_action_refresh():
    await asyncio.to_thread(svc.poll_router_sync)
    await asyncio.to_thread(svc.poll_wan_ip_sync)
    await asyncio.to_thread(svc.poll_ont_sync)
    await asyncio.to_thread(svc.scan_devices_sync)
    await asyncio.to_thread(svc.check_all_monitors_sync)
    return {"status": "ok", "message": "Seluruh telemetri, perangkat, dan uptime monitor berhasil diperbarui."}


@app.post("/api/action/reboot-router")
@app.post("/api/action/reboot-tenda")
async def api_action_reboot_router():
    ok, msg = await asyncio.to_thread(svc.router_adapter.reboot)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"status": "ok", "message": msg}


@app.post("/api/action/reboot-ont")
async def api_action_reboot_ont():
    ok, msg = await asyncio.to_thread(svc.ont_adapter.reboot)
    if not ok:
        raise HTTPException(status_code=400, detail=msg)
    return {"status": "ok", "message": msg}


@app.get("/api/isp-report")
def api_isp_report():
    with db.connect() as conn:
        up = db.compute_uptime_24h(conn)
        lp = conn.execute("SELECT * FROM pings ORDER BY id DESC LIMIT 1").fetchone()
        ls = conn.execute("SELECT * FROM speedtests ORDER BY id DESC LIMIT 1").fetchone()
    ont = svc.live_telemetry.get("ont", {})
    isp = ls["isp"] if (ls and ls["isp"]) else cfg.isp_name
    lines = [
        f"Laporan Gangguan Koneksi {isp} ({now_iso()})",
        "",
        f"1. Stabilitas 24 Jam: Uptime {up['uptime_pct']}% ({up['rto_samples']} RTO, {up['loss_samples']} packet loss) | 7 Hari: {up['sla_7d']['uptime_pct']}% | 30 Hari: {up['sla_30d']['uptime_pct']}%.",
    ]
    if up["bad_hours"]:
        lines.append("   Jam terdampak (24J): " + ", ".join(up["bad_hours"][-8:]))
    else:
        lines.append("   Tidak ada RTO pada 24 jam terakhir.")
    if lp:
        ont_seg = f", {cfg.ont_name} {lp['ont_ms']} ms (Loss {round(lp['ont_loss'])}%)" if cfg.ont_ip else ""
        lines.append(
            f"2. Ping Terakhir: {cfg.router_name} {lp['tenda_ms']} ms (Loss {round(lp['tenda_loss'])}%){ont_seg}, "
            f"Internet {cfg.internet_ip} {lp['internet_ms'] if lp['internet_ms'] is not None else 'RTO'} ms (Loss {round(lp['internet_loss'])}%)."
        )
    if ont.get("connected"):
        lines.append(
            f"3. Kondisi Modem ONT ({ont.get('model', cfg.ont_name)}): "
            f"Rx {ont.get('rx_power', '-')} dBm, Tx {ont.get('tx_power', '-')} dBm, "
            f"Suhu {ont.get('temp_c', '-')} C, GPON BIP Errors: {ont.get('bip_errors', 0)}, Dropped: {ont.get('dropped_pkts', 0)}."
        )
    if ls:
        lines.append(
            f"4. Speedtest Terakhir ({ls['ts']}): Download {ls['download_mbps']} Mbps, Upload {ls['upload_mbps']} Mbps, "
            f"Ping {ls['ping_ms']} ms ({ls['server_name']})."
        )
    lines.append("")
    lines.append("Perangkat lokal dalam kondisi normal. Mohon bantu pengecekan kestabilan jalur di area saya.")
    return {"text": "\n".join(lines), "uptime_24h": up}


@app.get("/api/export/speedtests.csv")
def api_export_speedtests_csv():
    with db.connect() as conn:
        rows = conn.execute(
            "SELECT ts, download_mbps, upload_mbps, ping_ms, jitter_ms, packet_loss, isp, server_name, result_url FROM speedtests ORDER BY id DESC LIMIT 1000"
        ).fetchall()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["timestamp", "download_mbps", "upload_mbps", "ping_ms", "jitter_ms", "packet_loss", "isp", "server_name", "result_url"])
    for r in rows:
        w.writerow([r["ts"], r["download_mbps"], r["upload_mbps"], r["ping_ms"], r["jitter_ms"], r["packet_loss"], r["isp"], r["server_name"], r["result_url"]])
    return PlainTextResponse(
        buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="speedtests.csv"'},
    )


@app.get("/api/export/incidents.csv")
def api_export_incidents_csv():
    with db.connect() as conn:
        incs = db.compute_incidents(conn, hours=720, limit=500)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["start_ts", "end_ts", "duration_sec", "kind", "layer", "max_loss_pct", "samples"])
    for i in incs:
        w.writerow([i["start_ts"], i["end_ts"], i["duration_sec"], i["kind"], i["layer"], i["max_loss"], i["samples"]])
    return PlainTextResponse(
        buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="incidents_30d.csv"'},
    )


# --- Homelab Integrations: Compact JSON Summary (Homepage / Home Assistant) & Prometheus /metrics ---
@app.get("/api/summary")
def api_summary():
    with db.connect() as conn:
        lp = conn.execute("SELECT * FROM pings ORDER BY id DESC LIMIT 1").fetchone()
        ls = conn.execute("SELECT * FROM speedtests ORDER BY id DESC LIMIT 1").fetchone()
        up = db.compute_uptime_24h(conn)
        dev = conn.execute(
            "SELECT SUM(is_online) as online_cnt, SUM(CASE WHEN is_online=1 AND is_known=0 THEN 1 ELSE 0 END) as unk_cnt, SUM(CASE WHEN is_pinned=1 THEN 1 ELSE 0 END) as pinned_cnt FROM devices"
        ).fetchone()
        mons = conn.execute("SELECT last_status FROM monitors").fetchall()
    ont = svc.live_telemetry.get("ont", {})
    rtr = svc.live_telemetry.get("router", {})
    sev = "ok"
    if lp:
        if (lp["internet_loss"] or 0) >= 100 or lp["internet_ms"] is None:
            sev = "critical"
        elif (lp["internet_loss"] or 0) > 0:
            sev = "warning"
    return {
        "status": sev,
        "ping_router_ms": lp["tenda_ms"] if lp else None,
        "ping_ont_ms": lp["ont_ms"] if lp else None,
        "ping_internet_ms": lp["internet_ms"] if lp else None,
        "packet_loss_pct": lp["internet_loss"] if lp else None,
        "sla_24h_pct": up["uptime_pct"],
        "sla_7d_pct": up["sla_7d"]["uptime_pct"],
        "sla_30d_pct": up["sla_30d"]["uptime_pct"],
        "download_mbps": ls["download_mbps"] if ls else None,
        "upload_mbps": ls["upload_mbps"] if ls else None,
        "speedtest_ping_ms": ls["ping_ms"] if ls else None,
        "devices_online": int((dev["online_cnt"] or 0) if dev else 0),
        "devices_unknown": int((dev["unk_cnt"] or 0) if dev else 0),
        "devices_pinned": int((dev["pinned_cnt"] or 0) if dev else 0),
        "wan_down_mbps": round((float(rtr.get("wan_down_kbps", 0) or 0) * 8) / 1000, 2) if rtr.get("connected") else None,
        "wan_up_mbps": round((float(rtr.get("wan_up_kbps", 0) or 0) * 8) / 1000, 2) if rtr.get("connected") else None,
        "ont_rx_dbm": float(ont["rx_power"]) if ont.get("connected") and ont.get("rx_power") is not None else None,
        "ont_temp_c": float(ont["temp_c"]) if ont.get("connected") and ont.get("temp_c") is not None else None,
        "monitors_up": sum(1 for m in mons if m["last_status"] == "up"),
        "monitors_total": len(mons),
        "uptime_sec": int(time.time() - svc.start_ts),
    }


@app.get("/metrics")
def api_prometheus_metrics():
    with db.connect() as conn:
        lp = conn.execute("SELECT * FROM pings ORDER BY id DESC LIMIT 1").fetchone()
        ls = conn.execute("SELECT * FROM speedtests ORDER BY id DESC LIMIT 1").fetchone()
        up = db.compute_uptime_24h(conn)
        dev = conn.execute(
            "SELECT SUM(is_online) as online_cnt, SUM(CASE WHEN is_online=1 AND is_known=0 THEN 1 ELSE 0 END) as unk_cnt FROM devices"
        ).fetchone()
        mons = conn.execute("SELECT name, monitor_type, last_status, last_ms, uptime_24h FROM monitors ORDER BY id ASC").fetchall()

    ont = svc.live_telemetry.get("ont", {})
    rtr = svc.live_telemetry.get("router", {})
    lines = [
        "# HELP ncc_uptime_seconds Monitor process uptime in seconds",
        "# TYPE ncc_uptime_seconds gauge",
        f"ncc_uptime_seconds {int(time.time() - svc.start_ts)}",
        "# HELP ncc_sla_uptime_percent Rolling internet SLA uptime percentage",
        "# TYPE ncc_sla_uptime_percent gauge",
        f'ncc_sla_uptime_percent{{window="24h"}} {up["uptime_pct"]}',
        f'ncc_sla_uptime_percent{{window="7d"}} {up["sla_7d"]["uptime_pct"]}',
        f'ncc_sla_uptime_percent{{window="30d"}} {up["sla_30d"]["uptime_pct"]}',
    ]
    if lp:
        lines.append("# HELP ncc_ping_latency_ms Latest ICMP ping latency in milliseconds")
        lines.append("# TYPE ncc_ping_latency_ms gauge")
        if lp["tenda_ms"] is not None:
            lines.append(f'ncc_ping_latency_ms{{layer="router"}} {lp["tenda_ms"]}')
        if lp["ont_ms"] is not None:
            lines.append(f'ncc_ping_latency_ms{{layer="ont"}} {lp["ont_ms"]}')
        if lp["internet_ms"] is not None:
            lines.append(f'ncc_ping_latency_ms{{layer="internet"}} {lp["internet_ms"]}')
        lines.append("# HELP ncc_ping_packet_loss_percent Latest internet packet loss percentage")
        lines.append("# TYPE ncc_ping_packet_loss_percent gauge")
        lines.append(f'ncc_ping_packet_loss_percent{{layer="internet"}} {lp["internet_loss"] or 0}')
    if ls:
        lines.extend([
            "# HELP ncc_speedtest_download_mbps Latest measured download speed in Mbps",
            "# TYPE ncc_speedtest_download_mbps gauge",
            f"ncc_speedtest_download_mbps {ls['download_mbps']}",
            "# HELP ncc_speedtest_upload_mbps Latest measured upload speed in Mbps",
            "# TYPE ncc_speedtest_upload_mbps gauge",
            f"ncc_speedtest_upload_mbps {ls['upload_mbps']}",
            "# HELP ncc_speedtest_ping_ms Latest speedtest idle ping in milliseconds",
            "# TYPE ncc_speedtest_ping_ms gauge",
            f"ncc_speedtest_ping_ms {ls['ping_ms']}",
        ])
    if dev:
        lines.extend([
            "# HELP ncc_devices_online Number of currently online LAN/Wi-Fi devices",
            "# TYPE ncc_devices_online gauge",
            f"ncc_devices_online {int(dev['online_cnt'] or 0)}",
            "# HELP ncc_devices_unknown_online Number of currently online untrusted devices",
            "# TYPE ncc_devices_unknown_online gauge",
            f"ncc_devices_unknown_online {int(dev['unk_cnt'] or 0)}",
        ])
    if rtr.get("connected"):
        dl_m = round((float(rtr.get("wan_down_kbps", 0) or 0) * 8) / 1000, 2)
        ul_m = round((float(rtr.get("wan_up_kbps", 0) or 0) * 8) / 1000, 2)
        lines.extend([
            "# HELP ncc_router_wan_mbps Live router WAN throughput in Mbps",
            "# TYPE ncc_router_wan_mbps gauge",
            f'ncc_router_wan_mbps{{direction="download"}} {dl_m}',
            f'ncc_router_wan_mbps{{direction="upload"}} {ul_m}',
        ])
    if ont.get("connected"):
        try:
            rx_val = float(ont["rx_power"])
            lines.extend([
                "# HELP ncc_ont_rx_power_dbm Fiber ONT optical receive power in dBm",
                "# TYPE ncc_ont_rx_power_dbm gauge",
                f"ncc_ont_rx_power_dbm {rx_val}",
            ])
        except Exception:
            pass
        try:
            temp_val = float(ont["temp_c"])
            lines.extend([
                "# HELP ncc_ont_temperature_celsius Fiber ONT optical transceiver temperature in Celsius",
                "# TYPE ncc_ont_temperature_celsius gauge",
                f"ncc_ont_temperature_celsius {temp_val}",
            ])
        except Exception:
            pass
    if mons:
        lines.append("# HELP ncc_monitor_up Custom uptime monitor status (1=up, 0=down)")
        lines.append("# TYPE ncc_monitor_up gauge")
        for m in mons:
            safe_name = str(m["name"]).replace("\\", "\\\\").replace('"', '\\"')
            safe_type = str(m["monitor_type"]).replace('"', "")
            val = 1 if m["last_status"] == "up" else 0
            lines.append(f'ncc_monitor_up{{name="{safe_name}",type="{safe_type}"}} {val}')

    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4; charset=utf-8")
