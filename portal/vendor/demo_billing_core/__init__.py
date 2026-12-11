"""demo_billing_core: このラボ専用の架空の社内製部品（料金の計算）。"""

__version__ = "3.1.0"
COMPONENT_NAME = "demo_billing_core"
COMPONENT_TYPE = "proprietary"

_PLANS = {"standard": 48000, "light": 12000, "internal": 0}


def monthly_total(plan: str) -> int:
    return _PLANS.get(plan, 0)
