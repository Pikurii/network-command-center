import ipaddress
import json
import re
import socket
import subprocess
import threading
import time
from collections import deque
from datetime import datetime
from typing import Dict, List, Optional, Tuple

import httpx

from app.adapters import create_ont_adapter, create_router_adapter
from app.adapters.dns_adguard import AdGuardAdapter
from app.config import AppConfig
from app.db import Database, now_iso


class NetworkMonitorService:
    def __init__(self, cfg: AppConfig, db: Database):
        self.cfg = cfg
        self.db = db
        self.router_adapter = create_router_adapter(cfg)
        self.ont_adapter = create_ont_adapter(cfg)
        self.adguard_adapter = AdGuardAdapter(cfg.adguard_url, cfg.adguard_user, cfg.adguard_pass)
        self._last_router_poll_ts = 0.0

        self.start_ts = time.time()
        self.speedtest_lock = threading.Lock()
        self.scan_lock = threading.Lock()
        self.is_speedtest_running = False
        self.is_scan_running = False
        self.initial_scan_done = False
        self.last_diagnosis_state = "OK"
        self.last_alert_times: Dict[str, float] = {}
        self.servers_cache: List[dict] = []
        self.servers_cache_ts: float = 0.0
        self.speedtest_live: dict = {
            "running": False,
            "engine": cfg.speedtest_engine if cfg.speedtest_engine in ("cloudflare", "ookla") else "cloudflare",
            "phase": "idle",
            "progress": 0.0,
            "overall_progress": 0.0,
            "current_mbps": 0.0,
            "download_mbps": None,
            "upload_mbps": None,
            "ping_ms": None,
            "jitter_ms": None,
            "dl_latency_ms": None,
            "ul_latency_ms": None,
            "packet_loss": None,
            "dl_bytes": 0,
            "ul_bytes": 0,
            "dl_samples": [],
            "ul_samples": [],
            "isp": None,
            "server_name": None,
            "server_id": None,
            "result_url": "",
            "notice": None,
            "error": None,
            "updated_at": None,
        }

        self.wan_history = deque(maxlen=48)
        self.live_telemetry = {
            "router": self.router_adapter.poll() if cfg.router_driver == "none" else {
                "enabled": True,
                "connected": False,
                "driver": cfg.router_driver,
                "model": cfg.router_name,
                "uptime_sec": 0,
                "wan_ip_local": "-",
                "wan_down_kbps": 0.0,
                "wan_up_kbps": 0.0,
                "wifi_24g": {"enabled": False, "ssid": "-", "mac": "-"},
                "wifi_5g": {"enabled": False, "ssid": "-", "mac": "-"},
                "clients": [],
                "blacklist": [],
                "mac_filter_enabled": False,
                "mac_filter_mode": "deny",
                "last_updated": None,
            },
            "wan": {
                "public_ipv4": "-",
                "public_ipv6": "-",
                "is_cgnat": None,
                "last_updated": None,
            },
            "ont": self.ont_adapter.poll() if cfg.ont_driver == "none" else {
                "enabled": True,
                "connected": False,
                "driver": cfg.ont_driver,
                "model": cfg.ont_name,
                "rx_power": None,
                "tx_power": None,
                "temp_c": None,
                "voltage_v": None,
                "bias_ma": None,
                "cpu_pct": None,
                "ram_pct": None,
                "bip_errors": 0,
                "dropped_pkts": 0,
                "lan_ports": [],
                "status_msg": "Menunggu koneksi ONT...",
                "last_updated": None,
            },
        }

    # --- Ping & DNS Utilities ---
    @staticmethod
    def ping_host(ip: str, count: int = 3) -> Tuple[Optional[float], float]:
        if not ip:
            return None, 0.0
        try:
            proc = subprocess.run(
                ["ping", "-c", str(count), "-W", "1", "-i", "0.2", ip],
                capture_output=True,
                text=True,
                timeout=max(6, count * 2),
            )
            out = proc.stdout
            loss_match = re.search(r"(\d+(?:\.\d+)?)%\s+packet loss", out)
            loss = float(loss_match.group(1)) if loss_match else 100.0
            rtt_match = re.search(
                r"rtt min/avg/max/mdev\s*=\s*[\d.]+/([\d.]+)/[\d.]+/[\d.]+", out
            )
            avg_ms = round(float(rtt_match.group(1)), 2) if rtt_match else None
            return avg_ms, loss
        except Exception:
            return None, 100.0

    @staticmethod
    def check_dns_ms(dns_ip: str, domain: str = "google.com") -> Optional[float]:
        if not dns_ip:
            return None
        tx_id = b"\xaa\xbb"
        flags = b"\x01\x00"
        counts = b"\x00\x01\x00\x00\x00\x00\x00\x00"
        qname = b"".join(bytes([len(p)]) + p.encode() for p in domain.split(".")) + b"\x00"
        query = tx_id + flags + counts + qname + b"\x00\x01\x00\x01"
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.0)
        t0 = time.perf_counter()
        try:
            s.sendto(query, (dns_ip, 53))
            data, _ = s.recvfrom(512)
            if data:
                return round((time.perf_counter() - t0) * 1000, 1)
        except Exception:
            return None
        finally:
            s.close()
        return None

    # --- Notifications ---
    def send_notification_sync(self, title: str, message: str, severity: str = "INFO") -> Tuple[bool, bool]:
        settings = self.db.get_settings()
        sent_discord = False
        sent_telegram = False

        color_map = {"CRITICAL": 0xEF4444, "WARNING": 0xF59E0B, "OK": 0x10B981, "INFO": 0x3B82F6}
        tag_map = {"CRITICAL": "[CRITICAL]", "WARNING": "[WARNING]", "OK": "[OK]", "INFO": "[INFO]"}
        tag = tag_map.get(severity, "[INFO]")

        if settings.get("discord_enabled") == "true" and settings.get("discord_webhook"):
            try:
                payload = {
                    "embeds": [
                        {
                            "title": f"{tag} {title}",
                            "description": message,
                            "color": color_map.get(severity, 0x3B82F6),
                            "footer": {"text": f"{self.cfg.app_title} • {now_iso()}"},
                        }
                    ]
                }
                with httpx.Client(timeout=8) as client:
                    r = client.post(settings["discord_webhook"].strip(), json=payload)
                    sent_discord = r.status_code in (200, 204)
            except Exception as e:
                print("Discord send error:", e)

        if (
            settings.get("telegram_enabled") == "true"
            and settings.get("telegram_bot_token")
            and settings.get("telegram_chat_id")
        ):
            try:
                token = settings["telegram_bot_token"].strip()
                chat_id = settings["telegram_chat_id"].strip()
                text = f"{tag} *{title}*\n{message}\n\n`{now_iso()}`"
                url = f"https://api.telegram.org/bot{token}/sendMessage"
                with httpx.Client(timeout=8) as client:
                    r = client.post(url, json={"chat_id": chat_id, "text": text, "parse_mode": "Markdown"})
                    sent_telegram = r.status_code == 200
            except Exception as e:
                print("Telegram send error:", e)

        return sent_discord, sent_telegram

    def trigger_alert(self, alert_type: str, severity: str, title: str, message: str, cooldown_sec: int = 300):
        now_ts = time.time()
        last_ts = self.last_alert_times.get(alert_type, 0)
        if cooldown_sec > 0 and (now_ts - last_ts) < cooldown_sec:
            return
        self.last_alert_times[alert_type] = now_ts

        sent_d, sent_t = self.send_notification_sync(title, message, severity)
        with self.db.connect() as db:
            db.execute(
                """
                INSERT INTO alerts (ts, alert_type, severity, message, sent_discord, sent_telegram)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (now_iso(), alert_type, severity, f"{title}: {message}", int(sent_d), int(sent_t)),
            )

    # --- Telemetry Polling ---
    def poll_router_sync(self):
        if self.cfg.router_driver == "none":
            return
        res = self.router_adapter.poll()
        if res.get("skipped"):
            return
        if res.get("connected"):
            dl_k = float(res.get("wan_down_kbps", 0) or 0)
            ul_k = float(res.get("wan_up_kbps", 0) or 0)
            self.wan_history.append({
                "ts": now_iso()[11:19],
                "dl_mbps": round((dl_k * 8) / 1000.0, 2),
                "ul_mbps": round((ul_k * 8) / 1000.0, 2),
            })
            self.live_telemetry["router"] = res

            ts = now_iso()
            today_str = ts[:10]
            now_mono = time.time()
            dt = min(30.0, max(1.0, now_mono - self._last_router_poll_ts)) if self._last_router_poll_ts > 0 else float(self.cfg.telemetry_poll_sec)
            self._last_router_poll_ts = now_mono

            clients = res.get("clients", [])
            qos_map = res.get("qos_limits") if isinstance(res.get("qos_limits"), dict) else {}
            with self.db.connect() as db:
                for cl in clients:
                    mac = cl["mac"]
                    dl_add = int(max(0.0, float(cl.get("down_kbps", 0) or 0)) * 1024 * dt)
                    ul_add = int(max(0.0, float(cl.get("up_kbps", 0) or 0)) * 1024 * dt)
                    q_dl = int(cl.get("down_limit_kbps", 0) or 0)
                    q_ul = int(cl.get("up_limit_kbps", 0) or 0)
                    existing = db.execute(
                        "SELECT mac, usage_date, daily_dl_bytes, daily_ul_bytes, total_dl_bytes, total_ul_bytes FROM devices WHERE mac = ?",
                        (mac,),
                    ).fetchone()
                    if existing:
                        same_day = (existing["usage_date"] or "") == today_str
                        new_d_dl = (int(existing["daily_dl_bytes"] or 0) if same_day else 0) + dl_add
                        new_d_ul = (int(existing["daily_ul_bytes"] or 0) if same_day else 0) + ul_add
                        new_t_dl = int(existing["total_dl_bytes"] or 0) + dl_add
                        new_t_ul = int(existing["total_ul_bytes"] or 0) + ul_add
                        db.execute(
                            """
                            UPDATE devices
                            SET ip=?, hostname=?, vendor=?, connect_type=?, rssi=?, link_rate=?,
                                down_kbps=?, up_kbps=?, down_limit_kbps=?, up_limit_kbps=?,
                                daily_dl_bytes=?, daily_ul_bytes=?, total_dl_bytes=?, total_ul_bytes=?,
                                usage_date=?, last_seen=?, is_online=1
                            WHERE mac=?
                            """,
                            (
                                cl["ip"], cl["hostname"], cl["vendor"], cl["connect_type"],
                                cl["rssi"], cl["link_rate"], cl["down_kbps"], cl["up_kbps"],
                                q_dl, q_ul, new_d_dl, new_d_ul, new_t_dl, new_t_ul, today_str, ts, mac,
                            ),
                        )
                    else:
                        new_known = 0 if self.initial_scan_done else 1
                        db.execute(
                            """
                            INSERT INTO devices (mac, ip, hostname, vendor, custom_name, connect_type, rssi, link_rate, down_kbps, up_kbps, down_limit_kbps, up_limit_kbps, daily_dl_bytes, daily_ul_bytes, total_dl_bytes, total_ul_bytes, usage_date, first_seen, last_seen, is_online, is_known)
                            VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                            """,
                            (
                                mac, cl["ip"], cl["hostname"], cl["vendor"], cl["connect_type"],
                                cl["rssi"], cl["link_rate"], cl["down_kbps"], cl["up_kbps"],
                                q_dl, q_ul, dl_add, ul_add, dl_add, ul_add, today_str, ts, ts, new_known,
                            ),
                        )
                if qos_map:
                    for qm, (qdl, qul) in qos_map.items():
                        db.execute(
                            "UPDATE devices SET down_limit_kbps=?, up_limit_kbps=? WHERE mac=?",
                            (int(qdl), int(qul), qm),
                        )
        else:
            self.live_telemetry["router"]["connected"] = False

    def poll_wan_ip_sync(self):
        try:
            with httpx.Client(timeout=5) as c:
                r4 = c.get("https://api.ipify.org")
                ipv4 = r4.text.strip() if r4.status_code == 200 else "-"
                is_cgnat = None
                if ipv4 != "-":
                    router_wan = self.live_telemetry.get("router", {}).get("wan_ip_local", "")
                    if router_wan and router_wan != "-" and router_wan != ipv4:
                        is_cgnat = True
                    else:
                        parts = [int(x) for x in ipv4.split(".") if x.isdigit()]
                        if len(parts) == 4:
                            is_cgnat = (parts[0] == 10) or (parts[0] == 100 and 64 <= parts[1] <= 127)
                ipv6 = "-"
                try:
                    r6 = c.get("https://api64.ipify.org")
                    if r6.status_code == 200 and ":" in r6.text:
                        ipv6 = r6.text.strip()
                except Exception:
                    pass
                self.live_telemetry["wan"] = {
                    "public_ipv4": ipv4,
                    "public_ipv6": ipv6,
                    "is_cgnat": is_cgnat,
                    "last_updated": now_iso(),
                }
        except Exception as e:
            print("WAN IP check error:", e)

    def poll_ont_sync(self):
        if self.cfg.ont_driver == "none":
            return
        res = self.ont_adapter.poll()
        ont_tx = res.pop("ont_tx_bytes", None)
        ont_rx = res.pop("ont_rx_bytes", None)
        if res.get("connected") and ont_tx is not None and ont_rx is not None:
            mkey = datetime.now().strftime("%Y-%m")
            with self.db.connect() as db:
                row = db.execute("SELECT * FROM monthly_usage WHERE month_key = ?", (mkey,)).fetchone()
                if not row:
                    db.execute(
                        "INSERT INTO monthly_usage (month_key, dl_bytes, ul_bytes, last_ont_tx, last_ont_rx, reboots, updated_at) VALUES (?, 0, 0, ?, ?, 0, ?)",
                        (mkey, ont_tx, ont_rx, now_iso()),
                    )
                else:
                    reboots = row["reboots"]
                    if ont_tx >= row["last_ont_tx"]:
                        d_dl = ont_tx - row["last_ont_tx"]
                    else:
                        d_dl = ont_tx
                        reboots += 1
                    d_ul = (ont_rx - row["last_ont_rx"]) if ont_rx >= row["last_ont_rx"] else ont_rx
                    db.execute(
                        "UPDATE monthly_usage SET dl_bytes = dl_bytes + ?, ul_bytes = ul_bytes + ?, last_ont_tx = ?, last_ont_rx = ?, reboots = ?, updated_at = ? WHERE month_key = ?",
                        (d_dl, d_ul, ont_tx, ont_rx, reboots, now_iso(), mkey),
                    )
        self.live_telemetry["ont"].update(res)

    # --- Diagnosis Evaluation ---
    def evaluate_diagnosis(
        self,
        router_ms: Optional[float],
        router_loss: float,
        ont_ms: Optional[float],
        ont_loss: float,
        inet_ms: Optional[float],
        inet_loss: float,
        ping_threshold: float,
    ) -> Tuple[str, str, str]:
        has_ont = bool(self.cfg.ont_ip)
        if self.cfg.router_ip and (router_loss >= 100 or router_ms is None):
            return ("CRITICAL", f"{self.cfg.router_name} Tidak Merespon", f"Koneksi ke {self.cfg.router_name} ({self.cfg.router_ip}) terputus.")
        if has_ont and (ont_loss >= 100 or ont_ms is None):
            return ("CRITICAL", f"Koneksi ke {self.cfg.ont_name} Terputus", f"Router normal, tapi {self.cfg.ont_name} ({self.cfg.ont_ip}) tidak merespon.")
        if inet_loss >= 100 or inet_ms is None:
            return ("CRITICAL", f"Internet {self.cfg.isp_name} Terputus", f"Jaringan lokal normal, tetapi jalur ke Internet ({self.cfg.internet_ip}) terputus.")
        if inet_loss > 0 or router_loss > 0 or (has_ont and ont_loss > 0):
            return ("WARNING", "Terdeteksi Packet Loss", f"Paket data hilang (Router: {round(router_loss)}%, Internet: {round(inet_loss)}%).")
        if inet_ms > ping_threshold:
            return ("WARNING", "Latensi Internet Tinggi (Lag)", f"Ping ke Internet {inet_ms} ms (batas {int(ping_threshold)} ms), Router ({router_ms} ms) normal.")
        if has_ont:
            return ("OK", "Jaringan Normal & Stabil", f"Semua 3 lapis sehat ({self.cfg.router_name} {router_ms} ms • {self.cfg.ont_name} {ont_ms} ms • Internet {inet_ms} ms).")
        return ("OK", "Jaringan Normal & Stabil", f"Semua lapis sehat ({self.cfg.router_name} {router_ms} ms • Internet {inet_ms} ms).")

    # --- Speedtest (Real-Time JSONL Streaming + Quality Grading) ---
    @staticmethod
    def compute_network_quality(
        dl: Optional[float],
        ul: Optional[float],
        ping: Optional[float],
        jitter: Optional[float],
        dl_lat: Optional[float] = None,
        ul_lat: Optional[float] = None,
        loss: Optional[float] = None,
    ) -> dict:
        if dl is None or ul is None or ping is None:
            return {"streaming": None, "gaming": None, "video_call": None, "bufferbloat": None}
        jit = float(jitter or 0)
        pkt = float(loss or 0)
        loaded_max = max(float(dl_lat or ping), float(ul_lat or ping))
        bloat_delta = max(0.0, loaded_max - float(ping))

        # Video Streaming (Cloudflare-like criteria: DL bandwidth + low loss)
        if dl >= 50 and pkt <= 0.5 and ping <= 60:
            streaming = {"grade": "Sangat baik", "tone": "ok", "note": "4K UHD lancar"}
        elif dl >= 25 and pkt <= 1.5:
            streaming = {"grade": "Baik", "tone": "ok", "note": "1080p–4K stabil"}
        elif dl >= 10:
            streaming = {"grade": "Cukup", "tone": "warn", "note": "HD 1080p"}
        else:
            streaming = {"grade": "Kurang", "tone": "crit", "note": "Risiko buffering"}

        # Online Gaming (Low ping, low jitter, low loaded latency, 0% loss)
        if ping <= 25 and jit <= 5 and pkt == 0 and bloat_delta <= 25:
            gaming = {"grade": "Sangat baik", "tone": "ok", "note": "Kompetitif & responsif"}
        elif ping <= 50 and jit <= 15 and pkt <= 0.5 and bloat_delta <= 60:
            gaming = {"grade": "Baik", "tone": "ok", "note": "Stabil untuk multiplayer"}
        elif ping <= 90 and pkt <= 2.0:
            gaming = {"grade": "Cukup", "tone": "warn", "note": "Sedikit lag saat penuh"}
        else:
            gaming = {"grade": "Kurang", "tone": "crit", "note": "Latensi / loss tinggi"}

        # Video Chatting (Balanced DL/UL + low jitter)
        if dl >= 15 and ul >= 10 and ping <= 45 and jit <= 10 and pkt <= 0.5:
            vcall = {"grade": "Sangat baik", "tone": "ok", "note": "HD tanpa putus"}
        elif dl >= 8 and ul >= 5 and ping <= 80 and pkt <= 1.5:
            vcall = {"grade": "Baik", "tone": "ok", "note": "Jelas & stabil"}
        elif dl >= 3 and ul >= 2:
            vcall = {"grade": "Cukup", "tone": "warn", "note": "Kualitas standar"}
        else:
            vcall = {"grade": "Kurang", "tone": "crit", "note": "Rentan patah-patah"}

        # Bufferbloat Grade (Delta loaded latency vs idle ping)
        if dl_lat is None and ul_lat is None:
            bloat = None
        elif bloat_delta <= 5:
            bloat = {"grade": "A+", "tone": "ok", "delta_ms": round(bloat_delta, 1)}
        elif bloat_delta <= 20:
            bloat = {"grade": "A", "tone": "ok", "delta_ms": round(bloat_delta, 1)}
        elif bloat_delta <= 50:
            bloat = {"grade": "B", "tone": "ok", "delta_ms": round(bloat_delta, 1)}
        elif bloat_delta <= 100:
            bloat = {"grade": "C", "tone": "warn", "delta_ms": round(bloat_delta, 1)}
        else:
            bloat = {"grade": "D", "tone": "crit", "delta_ms": round(bloat_delta, 1)}

        return {"streaming": streaming, "gaming": gaming, "video_call": vcall, "bufferbloat": bloat}

    def list_speedtest_servers_sync(self, force: bool = False) -> List[dict]:
        if not force and self.servers_cache and (time.time() - self.servers_cache_ts) < 600:
            return self.servers_cache
        try:
            proc = subprocess.run(
                ["speedtest", "--accept-license", "--accept-gdpr", "-L", "--format=json"],
                capture_output=True,
                text=True,
                timeout=20,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                data = json.loads(proc.stdout)
                servers = [
                    {
                        "id": int(s.get("id")),
                        "name": s.get("name", ""),
                        "location": s.get("location", ""),
                        "country": s.get("country", ""),
                        "host": s.get("host", ""),
                    }
                    for s in (data.get("servers") or [])
                    if s.get("id")
                ]
                self.servers_cache = servers[:15]
                self.servers_cache_ts = time.time()
        except Exception as e:
            print("Speedtest server list error:", e)
        return self.servers_cache

    def _save_speedtest_record(
        self,
        dl_mbps: float,
        ul_mbps: float,
        ping_ms: float,
        jitter_ms: float,
        pkt_loss: float,
        isp: str,
        server_name: str,
        result_url: str,
        dl_lat_ms: Optional[float],
        ul_lat_ms: Optional[float],
        dl_bytes: int,
        ul_bytes: int,
    ) -> dict:
        with self.db.connect() as db:
            avg_row = db.execute(
                "SELECT AVG(download_mbps) as avg_dl, COUNT(*) as cnt FROM speedtests WHERE ts >= datetime('now', 'localtime', '-7 days')"
            ).fetchone()
            avg_dl = avg_row["avg_dl"] if avg_row and avg_row["cnt"] >= 3 else None

            db.execute(
                """
                INSERT INTO speedtests (ts, download_mbps, upload_mbps, ping_ms, jitter_ms, packet_loss, isp, server_name, result_url, dl_latency_ms, ul_latency_ms, dl_bytes, ul_bytes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (now_iso(), dl_mbps, ul_mbps, ping_ms, jitter_ms, pkt_loss, isp, server_name, result_url, dl_lat_ms, ul_lat_ms, dl_bytes, ul_bytes),
            )

        settings = self.db.get_settings()
        drop_pct = float(settings.get("speed_drop_pct", "50"))
        if avg_dl and avg_dl > 0 and dl_mbps < avg_dl * (1.0 - drop_pct / 100.0):
            self.trigger_alert(
                "SPEED_DROP",
                "WARNING",
                "Kecepatan Internet Turun Drastis",
                f"Download saat ini **{dl_mbps} Mbps**, turun di bawah rata-rata ({round(avg_dl, 1)} Mbps).",
                cooldown_sec=1800,
            )

        return {"ts": now_iso(), "download_mbps": dl_mbps, "upload_mbps": ul_mbps, "ping_ms": ping_ms}

    @staticmethod
    def _trimmed_jitter(rtts: List[float]) -> float:
        """Compute outlier-resistant jitter by trimming the top 20% spike deltas."""
        if len(rtts) < 2:
            return 0.0
        diffs = sorted(abs(rtts[i] - rtts[i - 1]) for i in range(1, len(rtts)))
        if len(diffs) >= 5:
            cut = max(1, int(len(diffs) * 0.2))
            diffs = diffs[:-cut]
        return round(sum(diffs) / len(diffs), 2) if diffs else 0.0

    def send_wol(self, mac: str) -> Tuple[bool, str]:
        """Broadcast a 102-byte Wake-on-LAN magic packet over UDP port 9."""
        clean = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
        if len(clean) != 12:
            return False, "Format MAC address tidak valid."
        try:
            packet = b"\xff" * 6 + bytes.fromhex(clean) * 16
            targets = ["255.255.255.255"]
            try:
                net = ipaddress.ip_network(self.cfg.lan_subnet, strict=False)
                bcast = str(net.broadcast_address)
                if bcast not in targets:
                    targets.insert(0, bcast)
            except Exception:
                pass
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                for dst in targets:
                    try:
                        s.sendto(packet, (dst, 9))
                    except Exception:
                        pass
            formatted = ":".join(clean[i:i+2] for i in range(0, 12, 2)).upper()
            return True, f"Magic packet WoL dikirim ke {formatted}."
        except Exception as e:
            return False, f"Gagal mengirim WoL: {str(e)[:120]}"

    def _run_cloudflare_body(self, notice: Optional[str] = None) -> Optional[dict]:
        """Self-contained multi-stream HTTPS speedtest against Cloudflare's global edge (zero rate limit)."""
        cf_down = "https://speed.cloudflare.com/__down"
        cf_up = "https://speed.cloudflare.com/__up"
        headers = {"User-Agent": "NetworkCommandCenter/1.0", "Cache-Control": "no-store"}

        self.speedtest_live.update({
            "running": True,
            "engine": "cloudflare",
            "phase": "connecting",
            "progress": 0.0,
            "overall_progress": 3.0,
            "current_mbps": 0.0,
            "download_mbps": None,
            "upload_mbps": None,
            "ping_ms": None,
            "jitter_ms": None,
            "dl_latency_ms": None,
            "ul_latency_ms": None,
            "packet_loss": 0.0,
            "dl_bytes": 0,
            "ul_bytes": 0,
            "dl_samples": [],
            "ul_samples": [],
            "isp": self.cfg.isp_name,
            "server_name": "Cloudflare Edge",
            "server_id": None,
            "result_url": "",
            "notice": notice,
            "error": None,
            "updated_at": now_iso(),
        })

        # Step 1: Idle Ping & Jitter (10 warm HTTPS probes)
        pop_code = ""
        rtts: List[float] = []
        with httpx.Client(timeout=8, headers=headers) as client:
            # Warmup TLS connection + detect Cloudflare PoP code from cf-ray
            try:
                rw = client.get(f"{cf_down}?bytes=0")
                ray = rw.headers.get("cf-ray", "")
                if "-" in ray:
                    pop_code = ray.rsplit("-", 1)[-1].upper()
            except Exception as e:
                self.speedtest_live["phase"] = "error"
                self.speedtest_live["error"] = f"Tidak dapat menghubungi Cloudflare Edge: {str(e)[:120]}"
                return None

            server_label = f"Cloudflare Edge ({pop_code})" if pop_code else "Cloudflare Edge"
            self.speedtest_live["server_name"] = server_label
            self.speedtest_live["phase"] = "ping"
            self.speedtest_live["overall_progress"] = 8.0

            for idx in range(10):
                t0 = time.perf_counter()
                try:
                    r = client.get(f"{cf_down}?bytes=0")
                    if r.status_code == 200:
                        rtts.append((time.perf_counter() - t0) * 1000.0)
                except Exception:
                    pass
                prog = (idx + 1) / 10.0
                self.speedtest_live["progress"] = round(prog, 3)
                self.speedtest_live["overall_progress"] = round(8.0 + prog * 12.0, 1)
                if rtts:
                    s_rtts = sorted(rtts)
                    med = s_rtts[len(s_rtts) // 2]
                    self.speedtest_live["ping_ms"] = round(med, 2)
                    self.speedtest_live["jitter_ms"] = self._trimmed_jitter(rtts)
                self.speedtest_live["updated_at"] = now_iso()

        if not rtts:
            self.speedtest_live["phase"] = "error"
            self.speedtest_live["error"] = "Gagal mengukur latensi ke Cloudflare Edge."
            return None

        rtts_sorted = sorted(rtts)
        idle_ping = round(rtts_sorted[len(rtts_sorted) // 2], 2)
        idle_jitter = self._trimmed_jitter(rtts)
        pkt_loss = round(((10 - len(rtts)) / 10.0) * 100.0, 2)

        # Helper: concurrent loaded-latency probe while bandwidth test runs
        def start_loaded_probe(stop_ev: threading.Event, out_list: List[float]):
            def _probe():
                with httpx.Client(timeout=4, headers=headers) as pc:
                    try:
                        pc.get(f"{cf_down}?bytes=0")
                    except Exception:
                        pass
                    while not stop_ev.is_set():
                        t0 = time.perf_counter()
                        try:
                            r = pc.get(f"{cf_down}?bytes=0")
                            if r.status_code == 200:
                                out_list.append((time.perf_counter() - t0) * 1000.0)
                        except Exception:
                            pass
                        stop_ev.wait(0.35)
            th = threading.Thread(target=_probe, daemon=True)
            th.start()
            return th

        # Step 2: Multi-Stream Download (4 parallel streams for 7.0s)
        dl_duration = 7.0
        dl_stop = threading.Event()
        dl_lock = threading.Lock()
        dl_total = [0]
        dl_loaded_rtts: List[float] = []

        def _dl_worker():
            with httpx.Client(timeout=12, headers=headers) as wc:
                while not dl_stop.is_set():
                    try:
                        with wc.stream("GET", f"{cf_down}?bytes=50000000") as resp:
                            for chunk in resp.iter_bytes(chunk_size=65536):
                                if dl_stop.is_set():
                                    break
                                if chunk:
                                    with dl_lock:
                                        dl_total[0] += len(chunk)
                    except Exception:
                        if dl_stop.is_set():
                            break
                        time.sleep(0.1)

        self.speedtest_live["phase"] = "download"
        self.speedtest_live["progress"] = 0.0
        t_dl_start = time.perf_counter()
        dl_workers = [threading.Thread(target=_dl_worker, daemon=True) for _ in range(6)]
        for w in dl_workers:
            w.start()
        dl_probe_th = start_loaded_probe(dl_stop, dl_loaded_rtts)

        dl_window = deque()  # (t, total_bytes)
        dl_rate_hist: List[float] = []
        while True:
            now_t = time.perf_counter()
            elapsed = now_t - t_dl_start
            if elapsed >= dl_duration:
                break
            with dl_lock:
                cur_b = dl_total[0]
            dl_window.append((now_t, cur_b))
            while len(dl_window) > 2 and (now_t - dl_window[0][0]) > 1.0:
                dl_window.popleft()
            if len(dl_window) >= 2:
                dt = max(0.05, dl_window[-1][0] - dl_window[0][0])
                inst_mbps = round(((dl_window[-1][1] - dl_window[0][1]) * 8) / dt / 1_000_000, 2)
            else:
                inst_mbps = round((cur_b * 8) / max(0.05, elapsed) / 1_000_000, 2)
            if elapsed > 0.6 and inst_mbps > 0:
                dl_rate_hist.append(inst_mbps)

            prog = min(1.0, elapsed / dl_duration)
            self.speedtest_live["progress"] = round(prog, 3)
            self.speedtest_live["overall_progress"] = round(20.0 + prog * 40.0, 1)
            self.speedtest_live["current_mbps"] = inst_mbps
            self.speedtest_live["download_mbps"] = inst_mbps
            self.speedtest_live["dl_bytes"] = cur_b
            if dl_loaded_rtts:
                sr = sorted(dl_loaded_rtts)
                self.speedtest_live["dl_latency_ms"] = round(sr[len(sr) // 2], 2)
            samples = self.speedtest_live["dl_samples"]
            if len(samples) < 240:
                samples.append({"p": round(prog * 100, 1), "mbps": inst_mbps})
            self.speedtest_live["updated_at"] = now_iso()
            time.sleep(0.08)

        dl_stop.set()
        for w in dl_workers:
            w.join(timeout=1.5)
        dl_probe_th.join(timeout=1.0)
        dl_elapsed = max(0.2, time.perf_counter() - t_dl_start)
        with dl_lock:
            final_dl_bytes = dl_total[0]
        if dl_rate_hist:
            s_dl = sorted(dl_rate_hist)
            # 75th percentile (matches Cloudflare/Ookla steady-state throughput reporting)
            dl_mbps = round(s_dl[min(len(s_dl) - 1, int(len(s_dl) * 0.75))], 2)
        else:
            dl_mbps = round((final_dl_bytes * 8) / dl_elapsed / 1_000_000, 2)
        dl_lat_ms = round(sorted(dl_loaded_rtts)[len(dl_loaded_rtts) // 2], 2) if dl_loaded_rtts else idle_ping
        self.speedtest_live["download_mbps"] = dl_mbps
        self.speedtest_live["dl_bytes"] = final_dl_bytes
        self.speedtest_live["dl_latency_ms"] = dl_lat_ms

        # Step 3: Multi-Stream Upload (4 parallel streams for 6.0s)
        ul_duration = 6.0
        ul_stop = threading.Event()
        ul_lock = threading.Lock()
        ul_total = [0]
        ul_loaded_rtts: List[float] = []
        chunk_64k = b"\x55" * 65536

        def _ul_gen(stop_ev: threading.Event, total_ref: List[int], lock_ref: threading.Lock):
            sent_this_req = 0
            max_req = 16 * 1024 * 1024  # 16 MB per POST
            while not stop_ev.is_set() and sent_this_req < max_req:
                yield chunk_64k
                sent_this_req += len(chunk_64k)
                with lock_ref:
                    total_ref[0] += len(chunk_64k)

        def _ul_worker():
            with httpx.Client(timeout=12, headers=headers) as wc:
                while not ul_stop.is_set():
                    try:
                        wc.post(cf_up, content=_ul_gen(ul_stop, ul_total, ul_lock))
                    except Exception:
                        if ul_stop.is_set():
                            break
                        time.sleep(0.1)

        self.speedtest_live["phase"] = "upload"
        self.speedtest_live["progress"] = 0.0
        self.speedtest_live["current_mbps"] = 0.0
        t_ul_start = time.perf_counter()
        ul_workers = [threading.Thread(target=_ul_worker, daemon=True) for _ in range(4)]
        for w in ul_workers:
            w.start()
        ul_probe_th = start_loaded_probe(ul_stop, ul_loaded_rtts)

        ul_window = deque()
        ul_rate_hist: List[float] = []
        while True:
            now_t = time.perf_counter()
            elapsed = now_t - t_ul_start
            if elapsed >= ul_duration:
                break
            with ul_lock:
                cur_b = ul_total[0]
            ul_window.append((now_t, cur_b))
            while len(ul_window) > 2 and (now_t - ul_window[0][0]) > 1.0:
                ul_window.popleft()
            if len(ul_window) >= 2:
                dt = max(0.05, ul_window[-1][0] - ul_window[0][0])
                inst_mbps = round(((ul_window[-1][1] - ul_window[0][1]) * 8) / dt / 1_000_000, 2)
            else:
                inst_mbps = round((cur_b * 8) / max(0.05, elapsed) / 1_000_000, 2)
            if elapsed > 0.6 and inst_mbps > 0:
                ul_rate_hist.append(inst_mbps)

            prog = min(1.0, elapsed / ul_duration)
            self.speedtest_live["progress"] = round(prog, 3)
            self.speedtest_live["overall_progress"] = round(60.0 + prog * 38.0, 1)
            self.speedtest_live["current_mbps"] = inst_mbps
            self.speedtest_live["upload_mbps"] = inst_mbps
            self.speedtest_live["ul_bytes"] = cur_b
            if ul_loaded_rtts:
                sr = sorted(ul_loaded_rtts)
                self.speedtest_live["ul_latency_ms"] = round(sr[len(sr) // 2], 2)
            samples = self.speedtest_live["ul_samples"]
            if len(samples) < 240:
                samples.append({"p": round(prog * 100, 1), "mbps": inst_mbps})
            self.speedtest_live["updated_at"] = now_iso()
            time.sleep(0.08)

        ul_stop.set()
        for w in ul_workers:
            w.join(timeout=1.5)
        ul_probe_th.join(timeout=1.0)
        ul_elapsed = max(0.2, time.perf_counter() - t_ul_start)
        with ul_lock:
            final_ul_bytes = ul_total[0]
        if ul_rate_hist:
            s_ul = sorted(ul_rate_hist)
            ul_mbps = round(s_ul[min(len(s_ul) - 1, int(len(s_ul) * 0.75))], 2)
        else:
            ul_mbps = round((final_ul_bytes * 8) / ul_elapsed / 1_000_000, 2)
        ul_lat_ms = round(sorted(ul_loaded_rtts)[len(ul_loaded_rtts) // 2], 2) if ul_loaded_rtts else idle_ping

        isp = self.cfg.isp_name
        with self.db.connect() as db:
            prev_isp = db.execute("SELECT isp FROM speedtests WHERE isp IS NOT NULL AND isp != '' ORDER BY id DESC LIMIT 1").fetchone()
            if prev_isp and prev_isp["isp"]:
                isp = prev_isp["isp"]

        self.speedtest_live.update({
            "phase": "done",
            "progress": 1.0,
            "overall_progress": 100.0,
            "current_mbps": dl_mbps,
            "download_mbps": dl_mbps,
            "upload_mbps": ul_mbps,
            "ping_ms": idle_ping,
            "jitter_ms": idle_jitter,
            "dl_latency_ms": dl_lat_ms,
            "ul_latency_ms": ul_lat_ms,
            "packet_loss": pkt_loss,
            "dl_bytes": final_dl_bytes,
            "ul_bytes": final_ul_bytes,
            "isp": isp,
            "server_name": server_label,
            "result_url": "",
            "error": None,
            "updated_at": now_iso(),
        })

        return self._save_speedtest_record(
            dl_mbps, ul_mbps, idle_ping, idle_jitter, pkt_loss, isp, server_label, "", dl_lat_ms, ul_lat_ms, final_dl_bytes, final_ul_bytes
        )

    def run_speedtest_sync(self, server_id: Optional[int] = None, engine: Optional[str] = None) -> Optional[dict]:
        if not self.speedtest_lock.acquire(blocking=False):
            return None
        self.is_speedtest_running = True
        chosen = (engine or self.cfg.speedtest_engine or "ookla_fallback").strip().lower()
        if chosen in ("ookla_fallback", "ookla"):
            chosen = "ookla"
        elif chosen != "cloudflare":
            chosen = "cloudflare"

        proc = None
        try:
            if chosen == "cloudflare":
                return self._run_cloudflare_body()

            # Ookla CLI Engine (with automatic fallback to Cloudflare on rate-limit)
            self.speedtest_live.update({
                "running": True,
                "engine": "ookla",
                "phase": "connecting",
                "progress": 0.0,
                "overall_progress": 3.0,
                "current_mbps": 0.0,
                "download_mbps": None,
                "upload_mbps": None,
                "ping_ms": None,
                "jitter_ms": None,
                "dl_latency_ms": None,
                "ul_latency_ms": None,
                "packet_loss": None,
                "dl_bytes": 0,
                "ul_bytes": 0,
                "dl_samples": [],
                "ul_samples": [],
                "isp": self.cfg.isp_name,
                "server_name": "Memilih server Ookla...",
                "server_id": server_id,
                "result_url": "",
                "notice": None,
                "error": None,
                "updated_at": now_iso(),
            })

            cmd = [
                "speedtest",
                "--accept-license",
                "--accept-gdpr",
                "--format=jsonl",
                "--progress=yes",
                "--progress-update-interval=100",
            ]
            if server_id:
                cmd.extend(["-s", str(int(server_id))])

            result_data = None
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
            deadline = time.time() + 120
            assert proc.stdout is not None
            for raw_line in proc.stdout:
                if time.time() > deadline:
                    proc.kill()
                    raise TimeoutError("Speedtest melebihi batas waktu 120 detik.")
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue

                etype = ev.get("type")
                self.speedtest_live["updated_at"] = now_iso()

                if etype == "testStart":
                    srv = ev.get("server") or {}
                    sname = f"{srv.get('name', '')} ({srv.get('location', '')})".strip()
                    self.speedtest_live["isp"] = ev.get("isp") or self.cfg.isp_name
                    self.speedtest_live["server_name"] = sname or "Ookla Server"
                    self.speedtest_live["server_id"] = srv.get("id")
                    self.speedtest_live["phase"] = "ping"
                    self.speedtest_live["overall_progress"] = 8.0

                elif etype == "ping":
                    p = ev.get("ping") or {}
                    prog = float(p.get("progress", 0.0) or 0.0)
                    self.speedtest_live["phase"] = "ping"
                    self.speedtest_live["progress"] = round(prog, 3)
                    self.speedtest_live["overall_progress"] = round(8.0 + prog * 12.0, 1)
                    if p.get("latency") is not None:
                        self.speedtest_live["ping_ms"] = round(float(p["latency"]), 2)
                    if p.get("jitter") is not None:
                        self.speedtest_live["jitter_ms"] = round(float(p["jitter"]), 2)

                elif etype == "download":
                    dl = ev.get("download") or {}
                    prog = float(dl.get("progress", 0.0) or 0.0)
                    mbps = round(float(dl.get("bandwidth", 0) or 0) * 8 / 1_000_000, 2)
                    self.speedtest_live["phase"] = "download"
                    self.speedtest_live["progress"] = round(prog, 3)
                    self.speedtest_live["overall_progress"] = round(20.0 + prog * 40.0, 1)
                    self.speedtest_live["current_mbps"] = mbps
                    self.speedtest_live["download_mbps"] = mbps
                    self.speedtest_live["dl_bytes"] = int(dl.get("bytes", 0) or 0)
                    lat = dl.get("latency") or {}
                    if lat.get("iqm") is not None:
                        self.speedtest_live["dl_latency_ms"] = round(float(lat["iqm"]), 2)
                    samples = self.speedtest_live["dl_samples"]
                    if len(samples) < 240:
                        samples.append({"p": round(prog * 100, 1), "mbps": mbps})

                elif etype == "upload":
                    ul = ev.get("upload") or {}
                    prog = float(ul.get("progress", 0.0) or 0.0)
                    mbps = round(float(ul.get("bandwidth", 0) or 0) * 8 / 1_000_000, 2)
                    self.speedtest_live["phase"] = "upload"
                    self.speedtest_live["progress"] = round(prog, 3)
                    self.speedtest_live["overall_progress"] = round(60.0 + prog * 38.0, 1)
                    self.speedtest_live["current_mbps"] = mbps
                    self.speedtest_live["upload_mbps"] = mbps
                    self.speedtest_live["ul_bytes"] = int(ul.get("bytes", 0) or 0)
                    lat = ul.get("latency") or {}
                    if lat.get("iqm") is not None:
                        self.speedtest_live["ul_latency_ms"] = round(float(lat["iqm"]), 2)
                    samples = self.speedtest_live["ul_samples"]
                    if len(samples) < 240:
                        samples.append({"p": round(prog * 100, 1), "mbps": mbps})

                elif etype == "result":
                    result_data = ev

            proc.wait(timeout=10)
            if not result_data:
                err_txt = (proc.stderr.read() if proc.stderr else "").strip()
                if "limit reached" in err_txt.lower() or "too many requests" in err_txt.lower():
                    return self._run_cloudflare_body(
                        notice="Ookla sedang kena rate-limit (CGNAT) — otomatis beralih ke Cloudflare Edge."
                    )
                self.speedtest_live["phase"] = "error"
                self.speedtest_live["error"] = "Ookla tidak merespon. Coba gunakan mode Cloudflare."
                return None

            dl_mbps = round(result_data["download"]["bandwidth"] * 8 / 1_000_000, 2)
            ul_mbps = round(result_data["upload"]["bandwidth"] * 8 / 1_000_000, 2)
            ping_ms = round(result_data["ping"]["latency"], 2)
            jitter_ms = round(result_data["ping"].get("jitter", 0), 2)
            pkt_loss = round(result_data.get("packetLoss", 0), 2)
            dl_lat = (result_data["download"].get("latency") or {}).get("iqm")
            ul_lat = (result_data["upload"].get("latency") or {}).get("iqm")
            dl_lat_ms = round(float(dl_lat), 2) if dl_lat is not None else None
            ul_lat_ms = round(float(ul_lat), 2) if ul_lat is not None else None
            dl_bytes = int(result_data["download"].get("bytes", 0) or 0)
            ul_bytes = int(result_data["upload"].get("bytes", 0) or 0)
            isp = result_data.get("isp", self.cfg.isp_name)
            srv = result_data.get("server", {})
            server_name = f"{srv.get('name', '')} ({srv.get('location', '')})".strip()
            result_url = result_data.get("result", {}).get("url", "")

            self.speedtest_live.update({
                "phase": "done",
                "progress": 1.0,
                "overall_progress": 100.0,
                "current_mbps": dl_mbps,
                "download_mbps": dl_mbps,
                "upload_mbps": ul_mbps,
                "ping_ms": ping_ms,
                "jitter_ms": jitter_ms,
                "dl_latency_ms": dl_lat_ms,
                "ul_latency_ms": ul_lat_ms,
                "packet_loss": pkt_loss,
                "dl_bytes": dl_bytes,
                "ul_bytes": ul_bytes,
                "isp": isp,
                "server_name": server_name,
                "server_id": srv.get("id"),
                "result_url": result_url,
                "error": None,
                "updated_at": now_iso(),
            })

            return self._save_speedtest_record(
                dl_mbps, ul_mbps, ping_ms, jitter_ms, pkt_loss, isp, server_name, result_url, dl_lat_ms, ul_lat_ms, dl_bytes, ul_bytes
            )
        except Exception as e:
            print("Speedtest error:", e)
            self.speedtest_live["phase"] = "error"
            self.speedtest_live["error"] = str(e)[:160]
            return None
        finally:
            if proc and proc.poll() is None:
                try:
                    proc.kill()
                except Exception:
                    pass
            self.is_speedtest_running = False
            self.speedtest_live["running"] = False
            self.speedtest_lock.release()

    # --- LAN Device Discovery ---
    def scan_devices_sync(self) -> List[dict]:
        if not self.cfg.enable_lan_scan or not self.scan_lock.acquire(blocking=False):
            return []
        self.is_scan_running = True
        try:
            net = ipaddress.ip_network(self.cfg.lan_subnet, strict=False)
            subprocess.run(
                ["nmap", "-sn", "-n", str(net), "--max-retries", "1", "--host-timeout", "1s"],
                capture_output=True,
                text=True,
                timeout=35,
            )
            neigh = subprocess.run(["ip", "neigh", "show"], capture_output=True, text=True, timeout=5)
            found: Dict[str, dict] = {}
            for line in neigh.stdout.splitlines():
                m = re.match(
                    r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)",
                    line.strip(),
                )
                if m:
                    ip, mac, state = m.group(1), m.group(2).upper(), m.group(3)
                    try:
                        if ipaddress.ip_address(ip) in net and state in ("REACHABLE", "STALE", "DELAY", "PROBE"):
                            found[mac] = {"ip": ip, "mac": mac}
                    except Exception:
                        pass

            ts = now_iso()
            new_devices = []
            settings = self.db.get_settings()

            with self.db.connect() as db:
                db.execute("UPDATE devices SET is_online = 0")
                for mac, info in found.items():
                    existing = db.execute("SELECT * FROM devices WHERE mac = ?", (mac,)).fetchone()
                    if existing:
                        db.execute("UPDATE devices SET ip = ?, last_seen = ?, is_online = 1 WHERE mac = ?", (info["ip"], ts, mac))
                    else:
                        is_known = 1 if not self.initial_scan_done else 0
                        custom_name = self.cfg.router_name if info["ip"] == self.cfg.router_ip else ""
                        if custom_name:
                            is_known = 1
                        db.execute(
                            """
                            INSERT INTO devices (mac, ip, hostname, vendor, custom_name, connect_type, first_seen, last_seen, is_online, is_known)
                            VALUES (?, ?, '', '', ?, 'LAN', ?, ?, 1, ?)
                            """,
                            (mac, info["ip"], custom_name, ts, ts, is_known),
                        )
                        if self.initial_scan_done and not is_known:
                            new_devices.append(info)

            self.poll_router_sync()

            if self.initial_scan_done and new_devices and settings.get("alert_on_new_device") == "true":
                for d in new_devices:
                    self.trigger_alert(
                        f"NEW_DEV_{d['mac']}",
                        "INFO",
                        "Perangkat Baru Terdeteksi di Jaringan",
                        f"IP: `{d['ip']}`\nMAC: `{d['mac']}`",
                        cooldown_sec=3600,
                    )

            self.initial_scan_done = True
            return list(found.values())
        except Exception as e:
            print("Device scan error:", e)
            return []
        finally:
            self.is_scan_running = False
            self.scan_lock.release()

    # --- Custom Uptime Monitors (HTTP/HTTPS, ICMP Ping, TCP Port) ---
    def check_single_monitor_sync(self, mon: dict) -> dict:
        mtype = (mon["monitor_type"] or "http").lower()
        target = mon["target"].strip()
        is_up = False
        resp_ms = None
        code = None

        if mtype == "ping":
            avg_ms, loss = self.ping_host(target, count=2)
            is_up = (avg_ms is not None and loss < 100)
            resp_ms = avg_ms
        elif mtype == "tcp":
            host, sep, port_str = target.rpartition(":")
            host = host.strip("[] ")
            try:
                port = int(port_str)
                if not host or not (1 <= port <= 65535):
                    raise ValueError("Invalid TCP host:port")
                t0 = time.perf_counter()
                with socket.create_connection((host, port), timeout=4):
                    resp_ms = round((time.perf_counter() - t0) * 1000, 1)
                    is_up = True
                    code = port
            except Exception:
                resp_ms = None
                is_up = False
        else:
            url = target if target.startswith(("http://", "https://")) else f"https://{target}"
            t0 = time.perf_counter()
            try:
                with httpx.Client(timeout=6, follow_redirects=True, verify=False) as c:
                    r = c.get(url)
                    resp_ms = round((time.perf_counter() - t0) * 1000, 1)
                    code = r.status_code
                    is_up = 200 <= r.status_code < 400
            except Exception:
                resp_ms = None
                is_up = False

        ts = now_iso()
        prev_status = mon.get("last_status", "unknown")
        new_status = "up" if is_up else "down"

        with self.db.connect() as db:
            db.execute(
                "INSERT INTO monitor_checks (monitor_id, ts, is_up, response_ms, status_code) VALUES (?, ?, ?, ?, ?)",
                (mon["id"], ts, 1 if is_up else 0, resp_ms, code),
            )
            db.execute(
                "DELETE FROM monitor_checks WHERE ts < datetime('now', 'localtime', '-7 days')"
            )
            stat = db.execute(
                "SELECT COUNT(*) as tot, SUM(is_up) as up_cnt FROM monitor_checks WHERE monitor_id = ? AND ts >= datetime('now', 'localtime', '-24 hours')",
                (mon["id"],),
            ).fetchone()
            tot = int(stat["tot"] or 0)
            up_cnt = int(stat["up_cnt"] or 0)
            up_pct = round((up_cnt / tot) * 100, 2) if tot > 0 else (100.0 if is_up else 0.0)
            db.execute(
                "UPDATE monitors SET last_status=?, last_ms=?, last_code=?, last_checked=?, uptime_24h=? WHERE id=?",
                (new_status, resp_ms, code, ts, up_pct, mon["id"]),
            )

        settings = self.db.get_settings()
        if settings.get("alert_on_service_down", "true") == "true":
            if new_status == "down" and prev_status != "down":
                self.trigger_alert(
                    f"MON_DOWN_{mon['id']}",
                    "CRITICAL",
                    f"Layanan Down: {mon['name']}",
                    f"Target `{target}` ({mtype.upper()}) tidak dapat dijangkau (HTTP: {code or '-'}).",
                    cooldown_sec=300,
                )
            elif new_status == "up" and prev_status == "down":
                self.trigger_alert(
                    f"MON_UP_{mon['id']}",
                    "OK",
                    f"Layanan Pulih: {mon['name']}",
                    f"Target `{target}` kembali online ({resp_ms} ms).",
                    cooldown_sec=60,
                )

        return {"id": mon["id"], "status": new_status, "ms": resp_ms, "code": code, "uptime_24h": up_pct}

    def check_all_monitors_sync(self):
        with self.db.connect() as db:
            mons = [dict(r) for r in db.execute("SELECT * FROM monitors WHERE enabled = 1").fetchall()]
        for m in mons:
            self.check_single_monitor_sync(m)

    # --- 6-Point Deep Diagnosis ---
    def run_deep_diagnosis_sync(self) -> dict:
        checks = []
        issues = []

        # 1. Router Ping
        if self.cfg.router_ip:
            t_ms, t_loss = self.ping_host(self.cfg.router_ip)
            if t_loss >= 100 or t_ms is None:
                checks.append({"name": f"{self.cfg.router_name} ({self.cfg.router_ip})", "status": "CRITICAL", "detail": "Tidak merespon (100% loss)"})
                issues.append(f"{self.cfg.router_name} tidak merespon. Cek kabel atau restart router.")
            elif t_ms > 10 or t_loss > 0:
                checks.append({"name": f"{self.cfg.router_name} ({self.cfg.router_ip})", "status": "WARNING", "detail": f"{t_ms} ms (Loss {round(t_loss)}%)"})
                issues.append(f"Latensi ke {self.cfg.router_name} agak tinggi atau ada packet loss.")
            else:
                checks.append({"name": f"{self.cfg.router_name} ({self.cfg.router_ip})", "status": "OK", "detail": f"{t_ms} ms (0% loss)"})

        # 2. ONT Ping + Optical Health (when ONT configured)
        if self.cfg.ont_ip:
            o_ms, o_loss = self.ping_host(self.cfg.ont_ip)
            ont = self.live_telemetry.get("ont", {})
            if o_loss >= 100 or o_ms is None:
                checks.append({"name": f"{self.cfg.ont_name} ({self.cfg.ont_ip})", "status": "CRITICAL", "detail": "Tidak merespon (100% loss)"})
                issues.append(f"{self.cfg.ont_name} tidak merespon. Cek kabel LAN atau restart modem.")
            else:
                rx = ont.get("rx_power")
                temp = ont.get("temp_c")
                bip = ont.get("bip_errors", 0)
                rx_val = None
                try:
                    rx_val = float(rx) if rx is not None else None
                except Exception:
                    pass
                if rx_val is not None and rx_val < -27.0:
                    checks.append({"name": f"{self.cfg.ont_name} & Optik", "status": "WARNING", "detail": f"Ping {o_ms} ms • Redaman lemah ({rx} dBm)"})
                    issues.append(f"Redaman fiber optik lemah ({rx} dBm). Cek tekukan kabel patchcord fiber.")
                elif bip and int(bip) > 10:
                    checks.append({"name": f"{self.cfg.ont_name} & Optik", "status": "WARNING", "detail": f"Ping {o_ms} ms • BIP Errors: {bip}"})
                    issues.append("Terdeteksi error paket fiber (BIP Errors). Coba restart ONT.")
                else:
                    opt_part = f" • Rx {rx} dBm • Suhu {temp} °C" if rx else ""
                    checks.append({"name": f"{self.cfg.ont_name}", "status": "OK", "detail": f"Ping {o_ms} ms{opt_part}"})

        # 3. Internet Routing
        cf_ms, cf_loss = self.ping_host(self.cfg.internet_ip)
        gg_ms, gg_loss = self.ping_host(self.cfg.internet_backup_ip)
        if cf_loss >= 100 and gg_loss >= 100:
            checks.append({"name": f"Koneksi Internet {self.cfg.isp_name}", "status": "CRITICAL", "detail": f"Putus ({self.cfg.internet_ip} & {self.cfg.internet_backup_ip} unreachable)"})
            issues.append(f"Jalur Internet {self.cfg.isp_name} sedang terputus.")
        elif (cf_ms and cf_ms > 80) or cf_loss > 0:
            checks.append({"name": f"Koneksi Internet {self.cfg.isp_name}", "status": "WARNING", "detail": f"{self.cfg.internet_ip}: {cf_ms} ms (Loss {round(cf_loss)}%) • {self.cfg.internet_backup_ip}: {gg_ms} ms"})
            issues.append("Latensi ke Internet tinggi atau ada packet loss dari arah ISP.")
        else:
            checks.append({"name": f"Koneksi Internet {self.cfg.isp_name}", "status": "OK", "detail": f"{self.cfg.internet_ip}: {cf_ms} ms • {self.cfg.internet_backup_ip}: {gg_ms} ms"})

        # 4. Local DNS Check
        dns_target = self.cfg.dns_check_ip or self.cfg.router_ip
        if dns_target:
            dns_ms = self.check_dns_ms(dns_target)
            if dns_ms is None:
                checks.append({"name": f"{self.cfg.dns_check_name} ({dns_target})", "status": "CRITICAL", "detail": "DNS tidak merespon (Timeout)"})
                issues.append(f"DNS {dns_target} tidak merespon query DNS.")
            elif dns_ms > 150:
                checks.append({"name": f"{self.cfg.dns_check_name} ({dns_target})", "status": "WARNING", "detail": f"Respon lambat ({dns_ms} ms)"})
                issues.append(f"Respon DNS lambat ({dns_ms} ms).")
            else:
                checks.append({"name": f"{self.cfg.dns_check_name} ({dns_target})", "status": "OK", "detail": f"Cepat ({dns_ms} ms)"})

        # 5 & 6. Bandwidth Hogs & Weak Wi-Fi Clients
        hogs = []
        weak_wifi = []
        with self.db.connect() as db:
            devs = db.execute("SELECT * FROM devices WHERE is_online = 1").fetchall()
        for d in devs:
            dl_k = float(d["down_kbps"] or 0)
            ul_k = float(d["up_kbps"] or 0)
            name = d["custom_name"] or d["hostname"] or d["ip"]
            if dl_k > 1000 or ul_k > 1000:
                hogs.append(f"{name} ({round(dl_k/1000, 1)} MB/s DL, {round(ul_k/1000, 1)} MB/s UL)")
            if d["connect_type"] in ("2.4G", "5G") and d["rssi"]:
                try:
                    if int(d["rssi"]) < -78:
                        weak_wifi.append(f"{name} ({d['rssi']} dBm di {d['connect_type']})")
                except Exception:
                    pass

        if hogs:
            checks.append({"name": "Pemakaian Bandwidth Tinggi", "status": "WARNING", "detail": ", ".join(hogs)})
            issues.append("Ada perangkat yang menyedot bandwidth besar: " + ", ".join(hogs))
        else:
            checks.append({"name": "Pemakaian Bandwidth Rumah", "status": "OK", "detail": "Tidak ada perangkat yang menyedot trafik berlebihan"})

        if weak_wifi:
            checks.append({"name": "Kualitas Sinyal Wi-Fi Perangkat", "status": "WARNING", "detail": "Sinyal lemah: " + ", ".join(weak_wifi)})
            issues.append("Perangkat bersinyal Wi-Fi lemah terdeteksi.")
        else:
            checks.append({"name": "Kualitas Sinyal Wi-Fi Perangkat", "status": "OK", "detail": "Semua perangkat Wi-Fi memiliki sinyal baik"})

        overall = "OK"
        if any(c["status"] == "CRITICAL" for c in checks):
            overall = "CRITICAL"
        elif any(c["status"] == "WARNING" for c in checks):
            overall = "WARNING"

        summary = f"Semua {len(checks)} pemeriksaan sehat! Jaringan dalam kondisi optimal." if not issues else " | ".join(issues)
        return {"overall": overall, "summary": summary, "checks": checks, "ts": now_iso()}

    # --- Router MAC Blacklist ---
    def get_protected_macs(self) -> set:
        protected = set()
        # Local host network interfaces (prevents blocking the monitoring server itself)
        try:
            import glob
            for path in glob.glob("/sys/class/net/*/address"):
                try:
                    val = open(path, "r", encoding="utf-8").read().strip().upper()
                    if val and val != "00:00:00:00:00:00":
                        protected.add(val)
                except Exception:
                    pass
        except Exception:
            pass
        # Router Wi-Fi MACs & primary router IP entry in DB
        rtr = self.live_telemetry.get("router", {})
        for k in ("wifi_24g", "wifi_5g"):
            m = ((rtr.get(k) or {}).get("mac") or "").strip().upper()
            if m and m != "-":
                protected.add(m)
        if self.cfg.router_ip:
            try:
                with self.db.connect() as db:
                    rows = db.execute("SELECT mac FROM devices WHERE ip = ?", (self.cfg.router_ip,)).fetchall()
                    for r in rows:
                        if r["mac"]:
                            protected.add(r["mac"].upper())
            except Exception:
                pass
        return protected

    def set_device_blocked_sync(self, mac: str, blocked: bool) -> Tuple[bool, str]:
        if not getattr(self.router_adapter, "supports_blacklist", False):
            return False, "Router driver aktif belum mendukung fitur blacklist MAC."
        clean_mac = (mac or "").strip().upper()
        if not re.match(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$", clean_mac):
            return False, "Format alamat MAC tidak valid."

        if blocked:
            if clean_mac in self.get_protected_macs():
                return False, "Perangkat ini adalah router atau server monitor sendiri dan dilindungi dari pemblokiran."

        hostname = clean_mac
        with self.db.connect() as db:
            row = db.execute("SELECT custom_name, hostname, ip FROM devices WHERE mac = ?", (clean_mac,)).fetchone()
            if row:
                if blocked and self.cfg.router_ip and row["ip"] == self.cfg.router_ip:
                    return False, "Tidak dapat memblokir IP router utama."
                hostname = (row["custom_name"] or row["hostname"] or clean_mac).strip()

        ok, msg, updated_bl = self.router_adapter.set_blacklist(clean_mac, hostname, blocked)
        if ok:
            rtr = self.live_telemetry.get("router")
            if isinstance(rtr, dict):
                rtr["blacklist"] = updated_bl
                rtr["mac_filter_enabled"] = bool(updated_bl)
            if blocked:
                with self.db.connect() as db:
                    db.execute("UPDATE devices SET is_online = 0, down_kbps = 0, up_kbps = 0 WHERE mac = ?", (clean_mac,))
            self.trigger_alert(
                "DEVICE_BLOCKED" if blocked else "DEVICE_UNBLOCKED",
                "WARNING" if blocked else "OK",
                "Perangkat Diblokir" if blocked else "Blokir Perangkat Dibuka",
                f"{hostname} ({clean_mac}) {'dimasukkan ke blacklist router' if blocked else 'dihapus dari blacklist router'}.",
                cooldown_sec=0,
            )
        return ok, msg

    def set_device_qos_sync(self, mac: str, down_kbps: int, up_kbps: int) -> Tuple[bool, str]:
        if not getattr(self.router_adapter, "supports_qos", False):
            return False, "Router driver aktif belum mendukung fitur limit kecepatan (QoS)."
        clean_mac = (mac or "").strip().upper()
        if not re.match(r"^[0-9A-F]{2}(:[0-9A-F]{2}){5}$", clean_mac):
            return False, "Format alamat MAC tidak valid."
        dl = max(0, min(1_000_000, int(down_kbps or 0)))
        ul = max(0, min(1_000_000, int(up_kbps or 0)))
        hostname = clean_mac
        with self.db.connect() as db:
            row = db.execute("SELECT custom_name, hostname FROM devices WHERE mac = ?", (clean_mac,)).fetchone()
            if row:
                hostname = (row["custom_name"] or row["hostname"] or clean_mac).strip()
        ok, msg = self.router_adapter.set_qos_limit(clean_mac, hostname, dl, ul)
        if ok:
            with self.db.connect() as db:
                db.execute(
                    "UPDATE devices SET down_limit_kbps = ?, up_limit_kbps = ? WHERE mac = ?",
                    (dl, ul, clean_mac),
                )
        return ok, msg
