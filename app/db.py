import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Dict, List

from app.config import AppConfig, DEFAULT_SETTINGS


def now_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class Database:
    def __init__(self, cfg: AppConfig):
        self.cfg = cfg
        self.db_path = cfg.db_path

    @contextmanager
    def connect(self):
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def init(self):
        with self.connect() as db:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS pings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    tenda_ms REAL,
                    ont_ms REAL,
                    internet_ms REAL,
                    tenda_loss REAL DEFAULT 0,
                    ont_loss REAL DEFAULT 0,
                    internet_loss REAL DEFAULT 0
                )
                """
            )
            db.execute("CREATE INDEX IF NOT EXISTS idx_pings_ts ON pings(ts)")

            db.execute(
                """
                CREATE TABLE IF NOT EXISTS speedtests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    download_mbps REAL NOT NULL,
                    upload_mbps REAL NOT NULL,
                    ping_ms REAL NOT NULL,
                    jitter_ms REAL DEFAULT 0,
                    packet_loss REAL DEFAULT 0,
                    isp TEXT,
                    server_name TEXT,
                    result_url TEXT
                )
                """
            )
            db.execute("CREATE INDEX IF NOT EXISTS idx_speed_ts ON speedtests(ts)")
            speed_cols = {
                r["name"] for r in db.execute("PRAGMA table_info(speedtests)").fetchall()
            }
            for col, ctype in [
                ("dl_latency_ms", "REAL"),
                ("ul_latency_ms", "REAL"),
                ("dl_bytes", "INTEGER"),
                ("ul_bytes", "INTEGER"),
            ]:
                if col not in speed_cols:
                    db.execute(f"ALTER TABLE speedtests ADD COLUMN {col} {ctype}")

            db.execute(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    mac TEXT PRIMARY KEY,
                    ip TEXT,
                    hostname TEXT,
                    vendor TEXT,
                    custom_name TEXT,
                    connect_type TEXT DEFAULT 'LAN',
                    rssi TEXT,
                    link_rate INTEGER DEFAULT 0,
                    down_kbps REAL DEFAULT 0,
                    up_kbps REAL DEFAULT 0,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    is_online INTEGER DEFAULT 1,
                    is_known INTEGER DEFAULT 0,
                    is_pinned INTEGER DEFAULT 0,
                    down_limit_kbps INTEGER DEFAULT 0,
                    up_limit_kbps INTEGER DEFAULT 0,
                    daily_dl_bytes INTEGER DEFAULT 0,
                    daily_ul_bytes INTEGER DEFAULT 0,
                    total_dl_bytes INTEGER DEFAULT 0,
                    total_ul_bytes INTEGER DEFAULT 0,
                    usage_date TEXT DEFAULT ''
                )
                """
            )
            existing_cols = {
                r["name"] for r in db.execute("PRAGMA table_info(devices)").fetchall()
            }
            for col, ctype in [
                ("connect_type", "TEXT DEFAULT 'LAN'"),
                ("rssi", "TEXT"),
                ("link_rate", "INTEGER DEFAULT 0"),
                ("down_kbps", "REAL DEFAULT 0"),
                ("up_kbps", "REAL DEFAULT 0"),
                ("is_pinned", "INTEGER DEFAULT 0"),
                ("down_limit_kbps", "INTEGER DEFAULT 0"),
                ("up_limit_kbps", "INTEGER DEFAULT 0"),
                ("daily_dl_bytes", "INTEGER DEFAULT 0"),
                ("daily_ul_bytes", "INTEGER DEFAULT 0"),
                ("total_dl_bytes", "INTEGER DEFAULT 0"),
                ("total_ul_bytes", "INTEGER DEFAULT 0"),
                ("usage_date", "TEXT DEFAULT ''"),
            ]:
                if col not in existing_cols:
                    db.execute(f"ALTER TABLE devices ADD COLUMN {col} {ctype}")

            db.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    message TEXT NOT NULL,
                    sent_discord INTEGER DEFAULT 0,
                    sent_telegram INTEGER DEFAULT 0
                )
                """
            )

            db.execute(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )

            db.execute(
                """
                CREATE TABLE IF NOT EXISTS monthly_usage (
                    month_key TEXT PRIMARY KEY,
                    dl_bytes INTEGER DEFAULT 0,
                    ul_bytes INTEGER DEFAULT 0,
                    last_ont_tx INTEGER DEFAULT 0,
                    last_ont_rx INTEGER DEFAULT 0,
                    reboots INTEGER DEFAULT 0,
                    updated_at TEXT
                )
                """
            )

            # Custom Service / Host Uptime Monitors (ICMP or HTTP/HTTPS)
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS monitors (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    monitor_type TEXT NOT NULL DEFAULT 'http',
                    target TEXT NOT NULL,
                    enabled INTEGER DEFAULT 1,
                    last_status TEXT DEFAULT 'unknown',
                    last_ms REAL,
                    last_code INTEGER,
                    last_checked TEXT,
                    uptime_24h REAL DEFAULT 100.0,
                    created_at TEXT NOT NULL
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS monitor_checks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    monitor_id INTEGER NOT NULL,
                    ts TEXT NOT NULL,
                    is_up INTEGER NOT NULL,
                    response_ms REAL,
                    status_code INTEGER,
                    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
                )
                """
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS idx_mon_checks ON monitor_checks(monitor_id, ts)"
            )

            for k, v in DEFAULT_SETTINGS.items():
                db.execute(
                    "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (k, v)
                )

            db.execute(
                "UPDATE devices SET connect_type = 'LAN' WHERE LOWER(COALESCE(connect_type, '')) IN ('wire', 'wired', 'eth', 'ethernet', '')"
            )
            if self.cfg.router_ip:
                db.execute(
                    "UPDATE devices SET custom_name = ?, is_known = 1 WHERE ip = ? AND (custom_name IS NULL OR custom_name = '')",
                    (self.cfg.router_name, self.cfg.router_ip),
                )

    def get_settings(self) -> Dict[str, str]:
        with self.connect() as db:
            rows = db.execute("SELECT key, value FROM settings").fetchall()
            res = dict(DEFAULT_SETTINGS)
            for r in rows:
                res[r["key"]] = r["value"]
            return res

    def compute_sla_summary(self, db, hours: int) -> dict:
        row = db.execute(
            """
            SELECT COUNT(*) as total,
                   SUM(CASE WHEN internet_loss >= 100 OR internet_ms IS NULL THEN 1 ELSE 0 END) as rto,
                   SUM(CASE WHEN internet_loss > 0 AND internet_loss < 100 THEN 1 ELSE 0 END) as loss,
                   ROUND(AVG(internet_ms), 1) as avg_ms
            FROM pings
            WHERE ts >= datetime('now', 'localtime', ?)
            """,
            (f"-{hours} hours",),
        ).fetchone()
        total = int(row["total"] or 0) if row else 0
        rto = int(row["rto"] or 0) if row else 0
        loss = int(row["loss"] or 0) if row else 0
        pct = round(((total - rto) / total) * 100, 2) if total > 0 else 100.0
        return {
            "uptime_pct": pct,
            "total_samples": total,
            "rto_samples": rto,
            "loss_samples": loss,
            "avg_ms": row["avg_ms"] if row else None,
        }

    def compute_uptime_24h(self, db) -> dict:
        now_dt = datetime.now().replace(minute=0, second=0, microsecond=0)
        start_dt = now_dt - timedelta(hours=23)
        start_str = start_dt.strftime("%Y-%m-%d %H:00:00")
        rows = db.execute(
            """
            SELECT substr(ts, 1, 13) as hr,
                   COUNT(*) as total,
                   SUM(CASE WHEN internet_loss >= 100 OR internet_ms IS NULL THEN 1 ELSE 0 END) as rto_cnt,
                   SUM(CASE WHEN internet_loss > 0 AND internet_loss < 100 THEN 1 ELSE 0 END) as loss_cnt,
                   ROUND(AVG(internet_ms), 1) as avg_ms
            FROM pings
            WHERE ts >= ?
            GROUP BY hr
            """,
            (start_str,),
        ).fetchall()
        by_hr = {r["hr"]: dict(r) for r in rows}

        buckets = []
        tot_samples = 0
        tot_rto = 0
        tot_loss = 0
        bad_hours = []
        for i in range(24):
            dt = start_dt + timedelta(hours=i)
            key = dt.strftime("%Y-%m-%d %H")
            label = dt.strftime("%H:00")
            info = by_hr.get(key)
            if not info or info["total"] == 0:
                buckets.append(
                    {
                        "hour": label,
                        "date_hour": key,
                        "samples": 0,
                        "rto": 0,
                        "loss": 0,
                        "avg_ms": None,
                        "status": "nodata",
                    }
                )
                continue
            t = int(info["total"])
            r = int(info["rto_cnt"] or 0)
            l = int(info["loss_cnt"] or 0)
            tot_samples += t
            tot_rto += r
            tot_loss += l
            if r >= 2 or (r >= 1 and (r / t) >= 0.03):
                st = "crit"
            elif r > 0 or l > 0:
                st = "warn"
            else:
                st = "ok"
            if r > 0 or l > 0:
                bad_hours.append(f"{label} ({r}x RTO, {l}x loss)")
            buckets.append(
                {
                    "hour": label,
                    "date_hour": key,
                    "samples": t,
                    "rto": r,
                    "loss": l,
                    "avg_ms": info["avg_ms"],
                    "status": st,
                }
            )

        uptime_pct = (
            round(((tot_samples - tot_rto) / tot_samples) * 100, 2)
            if tot_samples > 0
            else 100.0
        )
        return {
            "uptime_pct": uptime_pct,
            "total_samples": tot_samples,
            "rto_samples": tot_rto,
            "loss_samples": tot_loss,
            "bad_hours": bad_hours,
            "buckets": buckets,
            "sla_7d": self.compute_sla_summary(db, 168),
            "sla_30d": self.compute_sla_summary(db, 720),
        }

    def compute_incidents(self, db, hours: int = 24, limit: int = 15) -> List[dict]:
        """Group consecutive RTO/high-loss ping samples into human-readable outage incidents."""
        rows = db.execute(
            """
            SELECT ts, tenda_loss, ont_loss, internet_loss, internet_ms
            FROM pings
            WHERE ts >= datetime('now', 'localtime', ?)
            ORDER BY id ASC
            """,
            (f"-{hours} hours",),
        ).fetchall()

        incidents = []
        active = None

        for r in rows:
            is_rto = r["internet_loss"] >= 100 or r["internet_ms"] is None
            is_loss = r["internet_loss"] > 0
            if is_rto or is_loss:
                kind = "RTO" if is_rto else "Packet Loss"
                layer = (
                    "Router"
                    if r["tenda_loss"] >= 100
                    else "Modem ONT"
                    if r["ont_loss"] >= 100
                    else "Internet / ISP"
                )
                if active is None:
                    active = {
                        "start_ts": r["ts"],
                        "end_ts": r["ts"],
                        "samples": 1,
                        "kind": kind,
                        "layer": layer,
                        "max_loss": round(float(r["internet_loss"] or 100)),
                    }
                else:
                    active["end_ts"] = r["ts"]
                    active["samples"] += 1
                    if kind == "RTO":
                        active["kind"] = "RTO"
                    active["max_loss"] = max(
                        active["max_loss"], round(float(r["internet_loss"] or 100))
                    )
            else:
                if active is not None:
                    incidents.append(self._finalize_incident(active))
                    active = None

        if active is not None:
            inc = self._finalize_incident(active)
            inc["ongoing"] = True
            incidents.append(inc)

        incidents.reverse()
        return incidents[:limit]

    @staticmethod
    def _finalize_incident(inc: dict) -> dict:
        try:
            t0 = datetime.strptime(inc["start_ts"], "%Y-%m-%d %H:%M:%S")
            t1 = datetime.strptime(inc["end_ts"], "%Y-%m-%d %H:%M:%S")
            dur = max(15, int((t1 - t0).total_seconds()) + 15)
        except Exception:
            dur = inc["samples"] * 15
        inc["duration_sec"] = dur
        inc["ongoing"] = False
        return inc
