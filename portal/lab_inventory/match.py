"""脆弱性情報との突き合わせ（solution：一元の部品表＋実行中の版との照合）。

使い方（portal コンテナの中で）:
  python3 -m lab_inventory.match                        # advisories/lab_advisories.json と突き合わせる
  python3 -m lab_inventory.match --feed-json '<JSON>'    # 渡した脆弱性情報と突き合わせる
  python3 -m lab_inventory.match --sbom-json '<JSON>'    # 別の部品表で照合する（ずれの検出の確認用）
  --fail-on-findings / --fail-on-drift                  # 該当・ずれがあれば終了コード 1 / 2（CI などで止める用）

出力は JSON 1行：
  {"inventory": [...], "drift": [...], "findings": [{"advisory_id", "component", "version"}, ...], ...}
"""
import argparse
import importlib
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
VENDOR_DIR = BASE / "vendor"
SBOM_PATH = BASE / "inventory" / "sbom.cdx.json"
POLICY_PATH = BASE / "inventory" / "scan_policy.json"
DEFAULT_FEED = BASE / "advisories" / "lab_advisories.json"


def runtime_components() -> dict[str, dict]:
    """実際に取り込まれている部品を、版と種別つきで数える（書類ではなく実物を見る）。"""
    found = {}
    for pkg in sorted(VENDOR_DIR.iterdir()):
        if not (pkg / "__init__.py").is_file():
            continue
        mod = importlib.import_module(pkg.name)
        found[pkg.name] = {
            "version": str(getattr(mod, "__version__", "unknown")),
            "type": str(getattr(mod, "COMPONENT_TYPE", "unknown")),
        }
    return found


def sbom_components(sbom: dict) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for c in sbom.get("components", []):
        if not isinstance(c, dict) or not c.get("name"):
            continue
        props = {p.get("name"): p.get("value") for p in c.get("properties", []) if isinstance(p, dict)}
        out.setdefault(str(c["name"]), []).append({
            "version": str(c.get("version")),
            "type": props.get("lab:component_type", "unknown"),
            "owner": props.get("lab:owner", "unknown"),
        })
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--feed", default=str(DEFAULT_FEED))
    ap.add_argument("--feed-json")
    ap.add_argument("--sbom-json")
    ap.add_argument("--fail-on-findings", action="store_true")
    ap.add_argument("--fail-on-drift", action="store_true")
    a = ap.parse_args()

    feed = json.loads(a.feed_json) if a.feed_json else json.loads(Path(a.feed).read_text(encoding="utf-8"))
    sbom = json.loads(a.sbom_json) if a.sbom_json else json.loads(SBOM_PATH.read_text(encoding="utf-8"))
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    scan_types = set(policy.get("scan_types", []))

    runtime = runtime_components()
    listed = sbom_components(sbom)

    drift = []
    for name, rt in runtime.items():
        entries = listed.get(name, [])
        if not entries:
            drift.append({"component": name, "kind": "missing_from_sbom", "runtime_version": rt["version"]})
        else:
            if len(entries) > 1:
                drift.append({"component": name, "kind": "duplicate_in_sbom",
                              "sbom_versions": [e["version"] for e in entries], "runtime_version": rt["version"]})
            for entry in entries:
                if entry["version"] != rt["version"]:
                    drift.append({"component": name, "kind": "version_mismatch",
                                  "sbom_version": entry["version"], "runtime_version": rt["version"]})
    for name, entries in listed.items():
        if name not in runtime:
            for entry in entries:
                drift.append({"component": name, "kind": "not_running", "sbom_version": entry["version"]})

    # 突き合わせの対象：実行中の版（正）＋部品表にだけある版（書類のずれ・重複も見落とさない）
    inventory = [{"component": n, "version": rt["version"], "type": rt["type"],
                  "owner": (listed.get(n) or [{}])[0].get("owner", "unassigned"), "source": "runtime"}
                 for n, rt in runtime.items()]
    seen = {(i["component"], i["version"]) for i in inventory}
    for n, entries in listed.items():
        for entry in entries:
            if (n, entry["version"]) not in seen:
                seen.add((n, entry["version"]))
                inventory.append({"component": n, "version": entry["version"], "type": entry["type"],
                                  "owner": entry["owner"], "source": "sbom"})

    findings = []
    for adv in feed.get("advisories", []):
        affected = adv.get("affected_versions", [])
        for comp in inventory:
            if comp["type"] in scan_types or comp["type"] == "unknown":
                if comp["component"] == adv.get("component") and comp["version"] in affected:
                    findings.append({"advisory_id": adv.get("id"), "component": comp["component"],
                                     "version": comp["version"], "owner": comp["owner"], "source": comp["source"]})

    print(json.dumps({
        "inventory_source": "central-sbom+runtime",
        "sbom": str(SBOM_PATH.relative_to(BASE)) if not a.sbom_json else "(--sbom-json)",
        "scan_types": sorted(scan_types),
        "inventory": inventory,
        "drift": drift,
        "findings": findings,
    }, ensure_ascii=False))
    if a.fail_on_findings and findings:
        return 1
    if a.fail_on_drift and drift:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
