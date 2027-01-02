from abc import ABC, abstractmethod
from typing import Any, Dict, Tuple


class RouterAdapter(ABC):
    """Base interface for optional Wi-Fi router telemetry & control plugins."""

    driver_id: str = "none"
    supports_blacklist: bool = False
    supports_qos: bool = False

    @abstractmethod
    def poll(self) -> Dict[str, Any]:
        """Return dict matching router telemetry schema (connected, uptime_sec, wan_down_kbps, etc.)."""

    @abstractmethod
    def reboot(self) -> Tuple[bool, str]:
        """Trigger a remote router reboot. Returns (success, message)."""

    def set_blacklist(self, mac: str, hostname: str, blocked: bool) -> Tuple[bool, str, list]:
        """Block or unblock a client MAC on the router. Returns (success, message, updated_blacklist)."""
        return False, "Router driver ini belum mendukung fitur blacklist MAC.", []

    def set_qos_limit(self, mac: str, hostname: str, down_kbps: int, up_kbps: int) -> Tuple[bool, str]:
        """Apply per-client speed limits in KB/s (0 = unlimited). Returns (success, message)."""
        return False, "Router driver ini belum mendukung fitur limit kecepatan (QoS)."


class OntAdapter(ABC):
    """Base interface for optional fiber ONT / modem telemetry & control plugins."""

    driver_id: str = "none"

    @abstractmethod
    def poll(self) -> Dict[str, Any]:
        """Return dict matching ONT telemetry schema (connected, rx_power, tx_power, temp_c, etc.)."""

    @abstractmethod
    def reboot(self) -> Tuple[bool, str]:
        """Trigger a remote ONT reboot. Returns (success, message)."""


class NullRouterAdapter(RouterAdapter):
    driver_id = "none"

    def __init__(self, router_name: str = "Primary Router"):
        self.router_name = router_name

    def poll(self) -> Dict[str, Any]:
        return {
            "enabled": False,
            "connected": False,
            "driver": "none",
            "model": self.router_name,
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
        }

    def reboot(self) -> Tuple[bool, str]:
        return False, "Router driver tidak diaktifkan (ROUTER_DRIVER=none)."


class NullOntAdapter(OntAdapter):
    driver_id = "none"

    def __init__(self, ont_name: str = "Modem / ONT"):
        self.ont_name = ont_name

    def poll(self) -> Dict[str, Any]:
        return {
            "enabled": False,
            "connected": False,
            "driver": "none",
            "model": self.ont_name,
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
            "ont_tx_bytes": None,
            "ont_rx_bytes": None,
            "status_msg": "ONT driver tidak diaktifkan (ONT_DRIVER=none).",
            "last_updated": None,
        }

    def reboot(self) -> Tuple[bool, str]:
        return False, "ONT driver tidak diaktifkan (ONT_DRIVER=none)."
