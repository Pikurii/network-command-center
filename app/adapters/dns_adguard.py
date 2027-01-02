from typing import Any, Dict, List, Tuple

import httpx


class AdGuardAdapter:
    """Optional AdGuard Home DNS & Parental Controls adapter."""

    def __init__(self, url: str, username: str = "", password: str = ""):
        self.url = (url or "").strip().rstrip("/")
        self.username = (username or "").strip()
        self.password = password or ""
        self.enabled = bool(self.url)

    def _auth(self):
        return (self.username, self.password) if self.username else None

    def get_snapshot(self) -> Dict[str, Any]:
        if not self.enabled:
            return {"enabled": False, "connected": False}
        try:
            with httpx.Client(timeout=5, auth=self._auth()) as c:
                st_r = c.get(f"{self.url}/control/status")
                if st_r.status_code != 200:
                    return {"enabled": True, "connected": False, "error": f"HTTP {st_r.status_code}"}
                st = st_r.json()

                stats = {}
                try:
                    sr = c.get(f"{self.url}/control/stats")
                    if sr.status_code == 200:
                        stats = sr.json()
                except Exception:
                    pass

                blocked_ids: List[str] = []
                schedule = {"time_zone": "Local"}
                try:
                    br = c.get(f"{self.url}/control/blocked_services/get")
                    if br.status_code == 200:
                        bj = br.json()
                        blocked_ids = list(bj.get("ids") or [])
                        if isinstance(bj.get("schedule"), dict):
                            schedule = bj["schedule"]
                except Exception:
                    pass

                all_services = []
                try:
                    ar = c.get(f"{self.url}/control/blocked_services/all")
                    if ar.status_code == 200:
                        for item in (ar.json().get("blocked_services") or []):
                            all_services.append({
                                "id": item.get("id", ""),
                                "name": item.get("name", item.get("id", "")),
                            })
                except Exception:
                    pass

                user_rules: List[str] = []
                try:
                    fr = c.get(f"{self.url}/control/filtering/status")
                    if fr.status_code == 200:
                        user_rules = list(fr.json().get("user_rules") or [])
                except Exception:
                    pass

                return {
                    "enabled": True,
                    "connected": True,
                    "version": st.get("version", ""),
                    "protection_enabled": bool(st.get("protection_enabled", True)),
                    "dns_queries": int(stats.get("num_dns_queries", 0) or 0),
                    "blocked_filtering": int(stats.get("num_blocked_filtering", 0) or 0),
                    "avg_processing_ms": round(float(stats.get("avg_processing_time", 0) or 0) * 1000, 1),
                    "blocked_services": blocked_ids,
                    "schedule": schedule,
                    "available_services": all_services,
                    "user_rules": user_rules,
                }
        except Exception as e:
            return {"enabled": True, "connected": False, "error": str(e)}

    def set_protection(self, enabled: bool) -> Tuple[bool, str]:
        if not self.enabled:
            return False, "AdGuard Home belum dikonfigurasi."
        try:
            with httpx.Client(timeout=5, auth=self._auth()) as c:
                r = c.post(f"{self.url}/control/protection", json={"enabled": bool(enabled)})
                if r.status_code == 200:
                    return True, "Proteksi DNS AdGuard diaktifkan." if enabled else "Proteksi DNS AdGuard dijeda."
                return False, f"AdGuard menolak perubahan (HTTP {r.status_code})."
        except Exception as e:
            return False, str(e)

    def set_blocked_services(self, ids: List[str]) -> Tuple[bool, str]:
        if not self.enabled:
            return False, "AdGuard Home belum dikonfigurasi."
        clean_ids = sorted({str(x).strip().lower() for x in ids if str(x).strip()})
        try:
            with httpx.Client(timeout=5, auth=self._auth()) as c:
                schedule = {"time_zone": "Local"}
                try:
                    cur = c.get(f"{self.url}/control/blocked_services/get")
                    if cur.status_code == 200 and isinstance(cur.json().get("schedule"), dict):
                        schedule = cur.json()["schedule"]
                except Exception:
                    pass
                r = c.put(
                    f"{self.url}/control/blocked_services/update",
                    json={"ids": clean_ids, "schedule": schedule},
                )
                if r.status_code == 200:
                    return True, f"Daftar blokir layanan diperbarui ({len(clean_ids)} aktif)."
                # Older AdGuard Home fallback
                r2 = c.post(f"{self.url}/control/blocked_services/set", json=clean_ids)
                if r2.status_code == 200:
                    return True, f"Daftar blokir layanan diperbarui ({len(clean_ids)} aktif)."
                return False, f"AdGuard gagal menyimpan layanan (HTTP {r.status_code})."
        except Exception as e:
            return False, str(e)

    def set_user_rules(self, rules: List[str]) -> Tuple[bool, str]:
        if not self.enabled:
            return False, "AdGuard Home belum dikonfigurasi."
        clean_rules = [str(x).strip() for x in rules if str(x).strip()]
        try:
            with httpx.Client(timeout=5, auth=self._auth()) as c:
                r = c.post(f"{self.url}/control/filtering/set_rules", json={"rules": clean_rules})
                if r.status_code == 200:
                    return True, f"Aturan blokir domain diperbarui ({len(clean_rules)} aturan)."
                return False, f"AdGuard gagal menyimpan aturan (HTTP {r.status_code})."
        except Exception as e:
            return False, str(e)
