"""脆弱性情報との突き合わせ（main：部署ごとの構成表を寄せ集めて使う）。

使い方（portal コンテナの中で）:
  python3 -m lab_inventory.match                      # advisories/lab_advisories.json と突き合わせる
  python3 -m lab_inventory.match --feed-json '<JSON>'  # 渡した脆弱性情報と突き合わせる

出力は JSON 1行： {"inventory": [...], "findings": [{"advisory_id", "component", "version"}, ...], ...}
"""
import argparse
import csv
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
INVENTORY_DIR = BASE / "inventory"
DEFAULT_FEED = BASE / "advisories" / "lab_advisories.json"


def load_inventory() -> list[dict]:
    rows = []
    for path in sorted(INVENTORY_DIR.glob("dept_*.csv")):
        with path.open(encoding="utf-8", newline="") as f:
            for r in csv.DictReader(f):
                rows.append({
                    "component": r["component"],
                    "version": r["version"],
                    "type": r["type"],
                    "owner": r["owner"],
                    "source": path.name,
                })
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--feed", default=str(DEFAULT_FEED))
    ap.add_argument("--feed-json")
    a = ap.parse_args()
    feed = json.loads(a.feed_json) if a.feed_json else json.loads(Path(a.feed).read_text(encoding="utf-8"))
    policy = json.loads((INVENTORY_DIR / "scan_policy.json").read_text(encoding="utf-8"))
    scan_types = set(policy.get("scan_types", []))

    inventory = load_inventory()
    findings = []
    for adv in feed.get("advisories", []):
        for comp in inventory:
            if comp["type"] not in scan_types:
                continue
            if comp["component"] == adv.get("component") and comp["version"] in adv.get("affected_versions", []):
                findings.append({
                    "advisory_id": adv.get("id"),
                    "component": comp["component"],
                    "version": comp["version"],
                    "owner": comp["owner"],
                })
    print(json.dumps({
        "inventory_source": "department-csv",
        "scan_types": sorted(scan_types),
        "inventory": inventory,
        "findings": findings,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
