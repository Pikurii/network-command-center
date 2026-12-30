from app.adapters.base import NullOntAdapter, NullRouterAdapter, OntAdapter, RouterAdapter
from app.adapters.ont_huawei import HuaweiEg8145Adapter
from app.adapters.router_tenda import TendaAxAdapter
from app.config import AppConfig


def create_router_adapter(cfg: AppConfig) -> RouterAdapter:
    drv = (cfg.router_driver or "none").lower()
    if drv == "tenda_ax":
        return TendaAxAdapter(
            ip=cfg.router_ip,
            username=cfg.router_user,
            password=cfg.router_pass,
            data_dir=cfg.data_dir,
            model_fallback=cfg.router_name,
        )
    return NullRouterAdapter(router_name=cfg.router_name)


def create_ont_adapter(cfg: AppConfig) -> OntAdapter:
    drv = (cfg.ont_driver or "none").lower()
    if drv in ("huawei_eg8145v5", "huawei_hg8245h", "huawei"):
        return HuaweiEg8145Adapter(
            ip=cfg.ont_ip,
            username=cfg.ont_user,
            password=cfg.ont_pass,
            model_fallback=cfg.ont_name,
        )
    return NullOntAdapter(ont_name=cfg.ont_name)
