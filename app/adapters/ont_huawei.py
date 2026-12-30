import base64
import re
from typing import Any, Dict, Tuple

import httpx

from app.adapters.base import OntAdapter
from app.db import now_iso


class HuaweiEg8145Adapter(OntAdapter):
    """Optical & hardware telemetry adapter for Huawei EchoLife GPON ONTs (EG8145V5 / HG8245H)."""

    driver_id = "huawei_eg8145v5"

    def __init__(self, ip: str, username: str, password: str, model_fallback: str = "Huawei EG8145V5"):
        self.ip = ip
        self.username = username
        self.password = password
        self.model_fallback = model_fallback

    @staticmethod
    def _unescape(s: str) -> str:
        return s.replace("\\x2e", ".").replace("\\x2d", "-").replace("\\x20", " ").strip()

    def _headers(self) -> Dict[str, str]:
        return {
            "User-Agent": "Mozilla/5.0",
            "Referer": f"http://{self.ip}/",
            "Origin": f"http://{self.ip}",
        }

    def poll(self) -> Dict[str, Any]:
        if not self.ip or not self.username or not self.password:
            return {
                "enabled": True,
                "connected": False,
                "driver": self.driver_id,
                "model": self.model_fallback,
                "status_msg": "Kredensial ONT belum diisi di .env.",
            }
        try:
            with httpx.Client(timeout=6, headers=self._headers()) as c:
                c.cookies.set("Cookie", "body:Language:english:id=-1")
                tok = c.post(f"http://{self.ip}/asp/GetRandCount.asp").text.strip().lstrip("\ufeff")
                if not tok or "<html" in tok.lower():
                    return {
                        "enabled": True,
                        "connected": False,
                        "driver": self.driver_id,
                        "model": self.model_fallback,
                        "status_msg": "Sesi Web ONT sedang dipakai di browser.",
                    }

                pw_b64 = base64.b64encode(self.password.encode("utf-8")).decode("utf-8")
                resp = c.post(
                    f"http://{self.ip}/login.cgi",
                    data={
                        "UserName": self.username,
                        "PassWord": pw_b64,
                        "Language": "english",
                        "x.X_HW_Token": tok,
                    },
                    follow_redirects=False,
                )
                if not resp.cookies and "sid=" not in resp.headers.get("set-cookie", "").lower():
                    return {
                        "enabled": True,
                        "connected": False,
                        "driver": self.driver_id,
                        "model": self.model_fallback,
                        "status_msg": "Login ONT gagal atau sesi sedang dipakai.",
                    }

                optic_r = c.get(f"http://{self.ip}/html/amp/opticinfo/opticinfo.asp")
                dev_r = c.get(f"http://{self.ip}/html/ssmp/deviceinfo/deviceinfo.asp")
                eth_r = c.get(f"http://{self.ip}/html/amp/ethinfo/ethinfo.asp")
                try:
                    c.post(f"http://{self.ip}/logout.cgi")
                except Exception:
                    pass

                rx_p = tx_p = temp_c = volt_v = bias_ma = None
                m_opt = re.search(r'new stOpticInfo\("InternetGatewayDevice\.[^)]+\)', optic_r.text)
                if m_opt:
                    fields = [self._unescape(x) for x in re.findall(r'"([^"]*)"', m_opt.group(0))]
                    if len(fields) >= 7:
                        tx_p, rx_p = fields[2], fields[3]
                        try:
                            volt_v = f"{int(fields[4]) / 1000:.2f}"
                        except Exception:
                            volt_v = fields[4]
                        temp_c, bias_ma = fields[5], fields[6]

                cpu_m = re.search(r"\bcpuUsed\s*=\s*'([^']+)'", dev_r.text)
                ram_m = re.search(r"\bmemUsed\s*=\s*'([^']+)'", dev_r.text)

                bip_errors = 0
                dropped_pkts = 0
                m_pon = re.search(r"new PONStats\([^)]+\)", eth_r.text)
                if m_pon:
                    pf = re.findall(r'"([^"]*)"', m_pon.group(0))
                    if len(pf) >= 8:
                        bip_errors = int(pf[4] or 0)
                        dropped_pkts = int(pf[3] or 0) + int(pf[7] or 0)

                lan_ports = []
                speed_map = {"0": "10M", "1": "100M", "2": "1000M", "3": "2.5G", "4": "10G"}
                for idx, m_ge in enumerate(re.finditer(r"new GEInfo\([^)]+\)", eth_r.text), start=1):
                    gf = re.findall(r'"([^"]*)"', m_ge.group(0))
                    if len(gf) >= 4:
                        mode, spd, st = gf[1], gf[2], gf[3]
                        up = st == "1"
                        spd_txt = f"{speed_map.get(spd, spd)} {'Full' if mode == '1' else 'Half'}" if up else "Idle"
                        lan_ports.append({"port": f"LAN {idx}", "up": up, "link": spd_txt})

                ont_tx = ont_rx = None
                m_eth1 = re.search(
                    r'new LANStats\("InternetGatewayDevice\.X_HW_DEBUG\.AMP\.LANPort\.1\.Statistics"[^)]+\)',
                    eth_r.text,
                )
                if m_eth1:
                    ef = re.findall(r'"([^"]*)"', m_eth1.group(0))
                    if len(ef) >= 13:
                        int_max = 4294967296
                        ont_tx = int(ef[4] or 0) * int_max + int(ef[3] or 0) + int(ef[6] or 0) * int_max + int(ef[5] or 0)
                        ont_rx = int(ef[10] or 0) * int_max + int(ef[9] or 0) + int(ef[12] or 0) * int_max + int(ef[11] or 0)

                return {
                    "enabled": True,
                    "connected": True,
                    "driver": self.driver_id,
                    "model": self.model_fallback,
                    "rx_power": rx_p,
                    "tx_power": tx_p,
                    "temp_c": temp_c,
                    "voltage_v": volt_v,
                    "bias_ma": bias_ma,
                    "cpu_pct": cpu_m.group(1) if cpu_m else None,
                    "ram_pct": ram_m.group(1) if ram_m else None,
                    "bip_errors": bip_errors,
                    "dropped_pkts": dropped_pkts,
                    "lan_ports": lan_ports,
                    "ont_tx_bytes": ont_tx,
                    "ont_rx_bytes": ont_rx,
                    "status_msg": "Terhubung ke ONT (Optical Link: OK)",
                    "last_updated": now_iso(),
                }
        except Exception as e:
            return {
                "enabled": True,
                "connected": False,
                "driver": self.driver_id,
                "model": self.model_fallback,
                "status_msg": f"Error koneksi ONT: {e}",
            }

    def reboot(self) -> Tuple[bool, str]:
        if not self.ip or not self.username or not self.password:
            return False, "Kredensial ONT belum diisi di .env."
        with httpx.Client(timeout=6, headers=self._headers()) as c:
            c.cookies.set("Cookie", "body:Language:english:id=-1")
            tok = c.post(f"http://{self.ip}/asp/GetRandCount.asp").text.strip().lstrip("\ufeff")
            if not tok or "<html" in tok.lower():
                return False, "Sesi Web ONT sedang dipakai."
            pw_b64 = base64.b64encode(self.password.encode("utf-8")).decode("utf-8")
            resp = c.post(
                f"http://{self.ip}/login.cgi",
                data={
                    "UserName": self.username,
                    "PassWord": pw_b64,
                    "Language": "english",
                    "x.X_HW_Token": tok,
                },
                follow_redirects=False,
            )
            if not resp.cookies and "sid=" not in resp.headers.get("set-cookie", "").lower():
                return False, "Login ke Huawei ONT gagal."
            rb = c.get(f"http://{self.ip}/html/ssmp/reboot/reboot.asp")
            m_tok = re.search(r'name="onttoken"\s+id="hwonttoken"\s+value="([^"]+)"', rb.text)
            ont_tok = m_tok.group(1) if m_tok else ""
            c.post(
                f"http://{self.ip}/html/ssmp/reboot/set.cgi?x=InternetGatewayDevice.X_HW_DEBUG.SMP.DM.ResetBoard&RequestFile=html/ssmp/reboot/reboot.asp",
                data={"x.X_HW_Token": ont_tok},
            )
            return True, f"Perintah reboot dikirim ke {self.model_fallback}! Tunggu ~60-90 detik."
