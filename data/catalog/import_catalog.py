#!/usr/bin/env python3
"""Import Qordex curated Telecom/Sat/PQC catalog + optional NetBox devicetype-library into PostGIS."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None


def sql_str(val: str | None) -> str:
    if val is None:
        return "NULL"
    return "'" + str(val).replace("'", "''") + "'"


def sql_json(obj: dict) -> str:
    raw = json.dumps(obj, ensure_ascii=True).replace("'", "''")
    return f"'{raw}'::jsonb"


def parse_netbox_yaml(path: Path) -> tuple[dict | None, str]:
    text = path.read_text(encoding="utf-8", errors="ignore")
    if yaml is not None:
        try:
            data = yaml.safe_load(text)
            if isinstance(data, dict) and data.get("manufacturer") and data.get("model"):
                return data, text
        except Exception:
            pass

    # Zero-dependency fallback extractor for top-level NetBox YAML fields
    m_vendor = re.search(r"^manufacturer:\s*['\"]?(.+?)['\"]?\s*$", text, re.MULTILINE)
    m_model = re.search(r"^model:\s*['\"]?(.+?)['\"]?\s*$", text, re.MULTILINE)
    if not m_vendor or not m_model:
        return None, text

    m_slug = re.search(r"^slug:\s*['\"]?(.+?)['\"]?\s*$", text, re.MULTILINE)
    m_u = re.search(r"^u_height:\s*([0-9]+(?:\.[0-9]+)?)", text, re.MULTILINE)
    m_role = re.search(r"^subdevice_role:\s*['\"]?(.+?)['\"]?\s*$", text, re.MULTILINE)
    return {
        "manufacturer": m_vendor.group(1).strip(),
        "model": m_model.group(1).strip(),
        "slug": m_slug.group(1).strip() if m_slug else None,
        "u_height": float(m_u.group(1)) if m_u else None,
        "subdevice_role": m_role.group(1).strip() if m_role else None,
    }, text


def classify_netbox_device(vendor: str, model: str, raw_text: str) -> str:
    label = f"{vendor} {model}".lower()
    raw_low = raw_text.lower()

    if any(k in label for k in ("fortigate", "palo alto", "pa-", "srx", "firepower", "asa ", "check point", "quantum", "usg", "xgs", "watchguard", "sonicwall", "stormshield", "opnsense", "pfsense", "sophos", "firewall", "netgate")):
        return "firewall"
    if any(k in label for k in ("big-ip", "f5 ", "netscaler", "a10 ", "thunder", "radware", "alteon", "infoblox", "bluecat", "efficientip", "kemp", "arbor")):
        return "load_balancer"
    if any(k in label for k in ("meraki mr", "catalyst 91", "aironet", "unifi u6", "u7", "uap", "aruba ap", "ap-", "ruckus", "velocloud", "edgeconnect", "silver peak", "cnpilot", "airengine", "mist ", "c9800", "wlc", "peplink")):
        return "sdwan_wlan"
    if any(k in label for k in ("osn ", "zxone", "zxmp", "ciena 6500", "waveserver", "1830 pss", "infinera", "fsp 3000", "fonst", "1finity", "packetlight", "smartoptics", "dwdm", "otn", "roadm", "mux")):
        return "dwdm_otn"
    if any(k in label for k in ("rtn9", "rtn3", "mini-link", "fibeair", "ipasolink", "wtm ", "wavence", "alfo", "zxmw", "ptp 820", "ptp 850", "airfiber", "siklu", "radwin", "mimosa")):
        return "microwave_radio"
    if any(k in label for k in ("newtec", "mdm2", "mdm3", "mdm5", "idirect", "skyedge", "gilat", "comtech", "cdm-", "uhp-", "hughes", "viasat", "starlink", "oneweb", "o3b", "vsat", "novelsat")):
        return "vsat_terminal"
    if any(k in label for k in ("ma5800", "ma5608", "zxa10", "isam", "lightspan", "an6000", "an5516", " olt", "olt-")):
        return "olt"
    if any(k in label for k in ("luna", "hsm", "nshield", "utimaco", "qkd", "cerberis", "quantis")):
        return "hsm_qkd"
    if any(k in label for k in ("ups", "smart-ups", "galaxy", "symmetra", "netsure", "liebert", "eaton", "apc ", "vertiv", "eltek", "victron", "riello", "socomec", "cyberpower", "tripp lite", "rectifier")):
        return "power_system"
    if any(k in label for k in ("pdu", "raritan", "servertech", "gei ", "scalance", "simatic", "modicon", "moxa", "teltonika", "netbotz", "akcp", "sensor", "rtu", "scada", "kvm", "opengear", "console server")):
        return "ot_scada_rtu"
    if any(k in label for k in ("powerstore", "powerscale", "powervault", "netapp", "aff ", "fas ", "pure storage", "flasharray", "synology", "qnap", "oceanstor", "alletra", "nimble", "isilon", "truenas", "nas", "san")):
        return "storage_san"
    if any(k in label for k in ("poweredge", "proliant", "thinksystem", "ucs ", "supermicro", "fusionserver", "r5300", "r5500", "dl380", "dl360", "r750", "r760", "r650", "r660", "server", "dgx", "compute")):
        return "server"
    if any(k in label for k in ("asr", "isr", "ncs", "ccr", "mx", "ptx", "acx", "ne40", "ne8000", "ar6", "7750", "7950", "7250", "m6000", "t8000", "router", "vyos", "edgerouter", "udm", "rb5009", "rb4011", "c8300", "c8200")):
        return "router"
    if any(k in label for k in ("catalyst", "nexus", "qfx", "ex2", "ex3", "ex4", "cloudengine", "s57", "s67", "crs", "arista", "7050", "7060", "7280", "powerswitch", "cx ", "omniswitch", "zxr10", "switch", "usw", "sn3", "sn4", "sn5", "procurve", "jl", "sg350", "cbs")):
        return "switch"
    if "power-outlets:" in raw_low and "interfaces:" not in raw_low:
        return "ot_scada_rtu"
    return "switch"


def main() -> None:
    parser = argparse.ArgumentParser(description="Build SQL loader for Qordex hardware_catalog.")
    parser.add_argument("--curated", type=Path, default=Path("data/catalog/telecom_sat_pqc_catalog.json"))
    parser.add_argument("--netbox-dir", type=Path, default=None, help="Path to cloned netbox-community/devicetype-library")
    parser.add_argument("--out", type=Path, default=Path("data/catalog/003_load_hardware_catalog.sql"))
    args = parser.parse_args()

    records: dict[tuple[str, str], dict] = {}

    # 1. Load NetBox community library first (so curated telecom entries take precedence on conflicts)
    nb_count = 0
    if args.netbox_dir is not None:
        dt_root = args.netbox_dir / "device-types"
        if not dt_root.exists():
            dt_root = args.netbox_dir
        for pattern in ("*.yaml", "*.yml"):
            for path in sorted(dt_root.rglob(pattern)):
                data, raw_text = parse_netbox_yaml(path)
                if not data:
                    continue
                vendor = str(data["manufacturer"]).strip()
                model = str(data["model"]).strip()
                if not vendor or not model:
                    continue
                u_val = data.get("u_height")
                try:
                    u_height = round(float(u_val), 1) if u_val is not None else None
                except (ValueError, TypeError):
                    u_height = None
                cat = classify_netbox_device(vendor, model, raw_text)
                records[(vendor, model)] = {
                    "vendor": vendor,
                    "model": model,
                    "category": cat,
                    "series": None,
                    "default_os": None,
                    "u_height": u_height,
                    "specs": {
                        "slug": data.get("slug"),
                        "subdevice_role": data.get("subdevice_role"),
                        "source_file": path.name,
                    },
                    "source": "netbox_devicetype_library",
                }
                nb_count += 1

    # 2. Load Qordex curated Telecom/VSAT/RF/Optical/QKD/Energy catalog
    curated = json.loads(args.curated.read_text(encoding="utf-8"))
    for item in curated:
        vendor = item["vendor"].strip()
        model = item["model"].strip()
        records[(vendor, model)] = {
            "vendor": vendor,
            "model": model,
            "category": item["category"],
            "series": item.get("series"),
            "default_os": item.get("default_os"),
            "u_height": item.get("u_height"),
            "specs": item.get("specs", {}),
            "source": "qordex_curated",
        }

    # 3. Emit single SQL transaction
    lines = [
        f"-- Qordex Hardware Catalog Loader (curated={len(curated)}, netbox={nb_count}, total={len(records)})",
        "BEGIN;",
    ]
    for rec in records.values():
        u_sql = "NULL" if rec["u_height"] is None else str(rec["u_height"])
        lines.append(
            "INSERT INTO hardware_catalog (vendor, model, category_code, series, default_os, u_height, specs, source) VALUES ("
            f"{sql_str(rec['vendor'])}, {sql_str(rec['model'])}, {sql_str(rec['category'])}, "
            f"{sql_str(rec['series'])}, {sql_str(rec['default_os'])}, {u_sql}, "
            f"{sql_json(rec['specs'])}, {sql_str(rec['source'])}"
            ") ON CONFLICT (vendor, model) DO UPDATE SET "
            "category_code = EXCLUDED.category_code, "
            "series = COALESCE(EXCLUDED.series, hardware_catalog.series), "
            "default_os = COALESCE(EXCLUDED.default_os, hardware_catalog.default_os), "
            "u_height = COALESCE(EXCLUDED.u_height, hardware_catalog.u_height), "
            "specs = hardware_catalog.specs || EXCLUDED.specs, "
            "source = EXCLUDED.source;"
        )
    lines.append("COMMIT;")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Generated {args.out}: curated={len(curated)}, netbox={nb_count}, unique_total={len(records)}")


if __name__ == "__main__":
    main()
