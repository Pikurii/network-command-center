import hashlib
import json
import os
import subprocess
import threading
import time
from typing import Any, Dict, Tuple

import httpx

from app.adapters.base import RouterAdapter
from app.db import now_iso


class TendaAxAdapter(RouterAdapter):
    """Telemetry, reboot, and MAC blacklist adapter for Tenda AX series routers (e.g. AX12 Pro V3.0)."""

    driver_id = "tenda_ax"
    supports_blacklist = True
    AES_IV_HEX = b"EU5H62G9ICGRNI43".hex()

    def __init__(self, ip: str, username: str, password: str, data_dir: str, model_fallback: str = "Tenda AX"):
        self.ip = ip
        self.username = username or "admin"
        self.password = password
        self.model_fallback = model_fallback
        self.session_file = os.path.join(data_dir, "tenda_session.json")
        self.lock = threading.Lock()
        self.session = {"stok": None, "sign": None}
        self.retry_after = 0.0
        self._load_session()

    def _load_session(self):
        try:
            if os.path.exists(self.session_file):
                with open(self.session_file, "r", encoding="utf-8") as f:
                    d = json.load(f)
                    if d.get("stok") and d.get("sign"):
                        self.session["stok"] = d["stok"]
                        self.session["sign"] = d["sign"]
        except Exception:
            pass

    def _save_session(self):
        try:
            os.makedirs(os.path.dirname(self.session_file), exist_ok=True)
            with open(self.session_file, "w", encoding="utf-8") as f:
                json.dump(self.session, f)
        except Exception:
            pass

    @classmethod
    def _aes_decrypt(cls, b64_str: str, key_str: str) -> str:
        key_hex = key_str.encode("utf-8").hex()
        p = subprocess.run(
            ["openssl", "enc", "-aes-128-cbc", "-d", "-base64", "-A", "-K", key_hex, "-iv", cls.AES_IV_HEX],
            input=b64_str,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return p.stdout

    @classmethod
    def _aes_encrypt(cls, plain_str: str, key_str: str) -> str:
        key_hex = key_str.encode("utf-8").hex()
        p = subprocess.run(
            ["openssl", "enc", "-aes-128-cbc", "-e", "-base64", "-A", "-K", key_hex, "-iv", cls.AES_IV_HEX],
            input=plain_str,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return p.stdout.strip()

    def _login(self, client: httpx.Client) -> bool:
        if time.time() < self.retry_after:
            return False
        pw_md5 = hashlib.md5(self.password.encode("utf-8")).hexdigest().upper()
        try:
            r = client.post(
                f"http://{self.ip}/login/Auth",
                json={"userName": self.username, "password": pw_md5},
            )
            if r.status_code == 200 and r.text.strip().startswith("{"):
                d = r.json()
                if d.get("errCode") == 0:
                    self.session["stok"] = d["stok"]
                    self.session["sign"] = d["sign"]
                    self.retry_after = 0.0
                    self._save_session()
                    return True
            elif r.status_code == 302:
                # Avoid resetting Tenda's idle timer on an orphaned session
                self.retry_after = time.time() + 45.0
        except Exception as e:
            print("Tenda login error:", e)
        return False

    def poll(self) -> Dict[str, Any]:
        if not self.password or not self.lock.acquire(blocking=False):
            return {"enabled": True, "connected": False, "driver": self.driver_id, "skipped": True}
        try:
            with httpx.Client(timeout=6) as c:
                if not self.session["stok"] and not self._login(c):
                    return {"enabled": True, "connected": False, "driver": self.driver_id}

                mods = "wanStatus,wifiBasicCfg,deviceList,macFilter"
                g = c.get(f"http://{self.ip}/;stok={self.session['stok']}/goform/getModules?modules={mods}")
                if g.status_code != 200 or not g.text.strip().startswith("{"):
                    if not self._login(c):
                        return {"enabled": True, "connected": False, "driver": self.driver_id}
                    g = c.get(f"http://{self.ip}/;stok={self.session['stok']}/goform/getModules?modules={mods}")

                if g.status_code != 200 or not g.text.strip().startswith("{"):
                    return {"enabled": True, "connected": False, "driver": self.driver_id}

                raw = self._aes_decrypt(g.json()["data"], self.session["sign"])
                if not raw.strip().startswith("{"):
                    return {"enabled": True, "connected": False, "driver": self.driver_id}
                data = json.loads(raw)

                wan = data.get("wanStatus", {})
                wifi = data.get("wifiBasicCfg", {})
                dev_list = data.get("deviceList", [])
                mf = data.get("macFilter", {}) if isinstance(data.get("macFilter"), dict) else {}
                clients = dev_list[0].get("onlineList", []) if (dev_list and isinstance(dev_list, list)) else []
                raw_bl = mf.get("blackList") if isinstance(mf.get("blackList"), list) else []
                blacklist = [
                    {
                        "mac": (b.get("mac") or "").strip().upper(),
                        "hostname": (b.get("hostname") or "").strip(),
                    }
                    for b in raw_bl
                    if b.get("mac")
                ]

                normalized_clients = []
                for cl in clients:
                    mac = (cl.get("mac") or "").upper()
                    if not mac:
                        continue
                    raw_ct = (cl.get("connectType") or "LAN").strip()
                    ctype = "LAN" if raw_ct.lower() in ("wire", "wired", "eth", "ethernet", "") else raw_ct
                    normalized_clients.append({
                        "mac": mac,
                        "ip": cl.get("ip", ""),
                        "hostname": (cl.get("hostname") or "").strip(),
                        "vendor": (cl.get("manufacturer") or "").strip(),
                        "connect_type": ctype,
                        "rssi": str(cl.get("rssi", "") or ""),
                        "link_rate": int(cl.get("deviceRate", 0) or 0),
                        "down_kbps": float(cl.get("downSpeed", 0) or 0),
                        "up_kbps": float(cl.get("upSpeed", 0) or 0),
                    })

                return {
                    "enabled": True,
                    "connected": True,
                    "driver": self.driver_id,
                    "model": dev_list[0].get("devModel", self.model_fallback) if dev_list else self.model_fallback,
                    "uptime_sec": int(wan.get("connectTime", 0) or 0),
                    "wan_ip_local": wan.get("wanIP", "-"),
                    "wan_down_kbps": float(wan.get("wanDownSpeed", 0) or 0),
                    "wan_up_kbps": float(wan.get("wanUpSpeed", 0) or 0),
                    "wifi_24g": {
                        "enabled": bool(wifi.get("wifiEn", False)),
                        "ssid": wifi.get("wifiSSID", "-"),
                        "mac": wifi.get("wifiMac", "-"),
                    },
                    "wifi_5g": {
                        "enabled": bool(wifi.get("wifiEn_5g", False)),
                        "ssid": wifi.get("wifiSSID_5g", "-"),
                        "mac": wifi.get("wifiMac_5g", "-"),
                    },
                    "clients": normalized_clients,
                    "blacklist": blacklist,
                    "mac_filter_enabled": bool(mf.get("macFilterEn", False)),
                    "mac_filter_mode": (mf.get("curFilterMode") or "deny").lower(),
                    "last_updated": now_iso(),
                }
        except Exception as e:
            print("Poll Tenda error:", e)
            return {"enabled": True, "connected": False, "driver": self.driver_id}
        finally:
            self.lock.release()

    def set_blacklist(self, mac: str, hostname: str, blocked: bool) -> Tuple[bool, str, list]:
        if not self.password:
            return False, "Password router belum dikonfigurasi di .env.", []
        target_mac = (mac or "").strip().upper()
        if not target_mac:
            return False, "Alamat MAC tidak valid.", []
        if not self.lock.acquire(timeout=8):
            return False, "Router sedang sibuk, coba lagi sebentar.", []
        try:
            with httpx.Client(timeout=8) as c:
                if not self.session["stok"] and not self._login(c):
                    return False, "Gagal login ke Router Tenda (sesi sedang dipakai).", []

                g = c.get(f"http://{self.ip}/;stok={self.session['stok']}/goform/getModules?modules=macFilter")
                if g.status_code != 200 or not g.text.strip().startswith("{"):
                    if not self._login(c):
                        return False, "Sesi Router Tenda kedaluwarsa dan gagal login ulang.", []
                    g = c.get(f"http://{self.ip}/;stok={self.session['stok']}/goform/getModules?modules=macFilter")

                if g.status_code != 200 or not g.text.strip().startswith("{"):
                    return False, f"Gagal membaca daftar blacklist router (HTTP {g.status_code}).", []

                raw = self._aes_decrypt(g.json().get("data", ""), self.session["sign"])
                if not raw.strip().startswith("{"):
                    return False, "Gagal mendekripsi respons macFilter dari router.", []
                mf = json.loads(raw).get("macFilter", {}) or {}

                cur_mode = (mf.get("curFilterMode") or "deny").lower()
                if mf.get("macFilterEn") and cur_mode == "allow":
                    return (
                        False,
                        "Router sedang memakai mode Whitelist. Ubah ke mode Blacklist di web router dulu agar perangkat lain tidak terputus.",
                        [],
                    )

                existing = mf.get("blackList") if isinstance(mf.get("blackList"), list) else []
                clean_list = []
                seen = set()
                for item in existing:
                    imac = (item.get("mac") or "").strip()
                    if not imac:
                        continue
                    u = imac.upper()
                    if u in seen:
                        continue
                    seen.add(u)
                    clean_list.append({"hostname": (item.get("hostname") or "").strip(), "mac": imac})

                if blocked:
                    if target_mac not in seen:
                        clean_name = (hostname or target_mac).strip()[:32]
                        clean_list.append({"hostname": clean_name, "mac": target_mac.lower()})
                else:
                    clean_list = [item for item in clean_list if item["mac"].upper() != target_mac]

                payload = {
                    "macFilter": {
                        "macFilterEn": True if clean_list else False,
                        "curFilterMode": "deny",
                        "blackList": clean_list,
                    }
                }
                enc = self._aes_encrypt(json.dumps(payload, separators=(",", ":")), self.session["sign"])
                r = c.post(
                    f"http://{self.ip}/;stok={self.session['stok']}/goform/setModules?modules=macFilter",
                    json={"data": enc},
                )
                if r.status_code != 200:
                    return False, f"Router menolak perubahan blacklist (HTTP {r.status_code}).", []

                resp_text = r.text.strip()
                if resp_text.startswith("{"):
                    rj = r.json()
                    if "data" in rj:
                        dec = self._aes_decrypt(rj["data"], self.session["sign"])
                        if dec.strip().startswith("{"):
                            dj = json.loads(dec)
                            if dj.get("errCode") not in (None, 0, "0"):
                                return False, f"Router mengembalikan error code {dj.get('errCode')}.", []
                    elif rj.get("errCode") not in (None, 0, "0"):
                        return False, f"Router mengembalikan error code {rj.get('errCode')}.", []

                normalized = [
                    {"mac": x["mac"].upper(), "hostname": x.get("hostname", "")}
                    for x in clean_list
                ]
                msg = (
                    f"{hostname or target_mac} ({target_mac}) berhasil diblokir di router."
                    if blocked
                    else f"{hostname or target_mac} ({target_mac}) berhasil dibuka blokirnya."
                )
                return True, msg, normalized
        except Exception as e:
            return False, f"Gagal mengubah blacklist router: {e}", []
        finally:
            self.lock.release()

    def reboot(self) -> Tuple[bool, str]:
        if not self.password:
            return False, "Password router belum dikonfigurasi di .env."
        with httpx.Client(timeout=6) as c:
            if not self.session["stok"] and not self._login(c):
                return False, "Gagal login ke Router Tenda (sesi sedang dipakai)."
            r = c.post(
                f"http://{self.ip}/;stok={self.session['stok']}/goform/setModules?modules=systemReboot",
                json={"systemReboot": {}},
            )
            if r.status_code == 200:
                self.session["stok"] = None
                self.session["sign"] = None
                self._save_session()
                return True, f"Perintah reboot dikirim ke {self.model_fallback}! Tunggu ~45-60 detik."
            return False, f"Router menolak perintah reboot (status {r.status_code})."
