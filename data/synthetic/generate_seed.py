#!/usr/bin/env python3
"""Catalog-driven deterministic synthetic telecom/enterprise topology generator for Qordex (PL04)."""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import random
from pathlib import Path

SCALES = {"small": 1, "medium": 3, "large": 8}
H3_RESOLUTION = 8


def h3_sql(asset: dict) -> str:
    """Real H3 cell computed by the database (h3_postgis), not a made-up string."""
    return (
        f"h3_lat_lng_to_cell(ST_SetSRID(ST_MakePoint({asset['lon']}, {asset['lat']}), 4326), "
        f"{H3_RESOLUTION})::text"
    )

CRYPTO_PROFILES = [
    ("SSH", "RSA-1024", 1024, "quantum_vulnerable", "critical", "Replace RSA-1024 immediately; plan hybrid ML-KEM + Ed25519"),
    ("SSH", "RSA-2048", 2048, "quantum_vulnerable", "high", "Schedule migration to hybrid X25519MLKEM768 key exchange"),
    ("TLS 1.2", "ECDSA-P256", 256, "quantum_vulnerable", "high", "Upgrade to TLS 1.3 with hybrid PQC key agreement"),
    ("IPsec IKEv2", "DH-MODP-2048", 2048, "quantum_vulnerable", "high", "Enable RFC 9370 hybrid post-quantum IKEv2"),
    ("SNMPv3", "AES-128-SHA1", 128, "quantum_vulnerable", "medium", "Migrate to AES-256-SHA256 and restrict management VRF"),
    ("NETCONF/SSH", "ECDSA-P384", 384, "quantum_vulnerable", "medium", "Track vendor roadmap for hybrid ML-KEM NETCONF transport"),
    ("TLS 1.3", "X25519MLKEM768", 768, "hybrid_transition", "low", "Monitor NIST IR 8547 timeline for full PQC cutover"),
    ("gNMI/TLS", "ML-KEM-768+ML-DSA-65", 768, "pqc_ready", "info", "Compliant with target PQC baseline"),
    ("QKD-Control", "BB84-ETSI-GS-QKD-014", 256, "pqc_ready", "info", "Quantum key distribution active on optical span"),
    ("Custom-API", "Undocumented-Cipher", 0, "unknown", "medium", "Run active CBOM inspection under approved RoE"),
]


def sql_str(val: str | None) -> str:
    if val is None:
        return "NULL"
    return "'" + val.replace("'", "''") + "'"


def sql_json(obj: dict) -> str:
    raw = json.dumps(obj, ensure_ascii=True).replace("'", "''")
    return f"'{raw}'::jsonb"


def haversine_km(lon1: float, lat1: float, lon2: float, lat2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return round(2 * r * math.asin(math.sqrt(a)), 3)


def make_polyline(lon1: float, lat1: float, lon2: float, lat2: float, bends: int, rng: random.Random) -> list[tuple[float, float]]:
    pts = [(lon1, lat1)]
    for i in range(1, bends + 1):
        t = i / (bends + 1)
        lon = lon1 + (lon2 - lon1) * t + rng.uniform(-0.18, 0.18)
        lat = lat1 + (lat2 - lat1) * t + rng.uniform(-0.18, 0.18)
        pts.append((round(lon, 5), round(lat, 5)))
    pts.append((lon2, lat2))
    return pts


def polyline_length_km(pts: list[tuple[float, float]]) -> float:
    return round(sum(haversine_km(a[0], a[1], b[0], b[1]) for a, b in zip(pts, pts[1:])), 3)


def generate(scale: str, seed: int, reset: bool) -> tuple[str, dict[str, int]]:
    rng = random.Random(seed)
    mult = SCALES[scale]
    ip_cursor = int(ipaddress.IPv4Address("10.20.0.1"))

    assets: list[dict] = []
    links: list[dict] = []
    provenances: list[dict] = []
    cryptos: list[dict] = []
    ipoe_logs: list[dict] = []

    def next_ip() -> str:
        nonlocal ip_cursor
        ip_cursor += 1
        return str(ipaddress.IPv4Address(ip_cursor))

    def add_asset(
        ext_id: str,
        name: str,
        atype: str,
        lon: float,
        lat: float,
        metadata: dict,
        site_tier: str,
        prefer_spec_key: str | None = None,
        prefer_spec_val: str | None = None,
    ) -> dict:
        mgmt_ip = None if atype == "site" else next_ip()
        if atype != "site":
            lon = round(lon + rng.uniform(-0.0008, 0.0008), 5)
            lat = round(lat + rng.uniform(-0.0008, 0.0008), 5)
        rec = {
            "external_id": ext_id,
            "name": name,
            "asset_type": atype,
            "mgmt_ip": mgmt_ip,
            "lon": lon,
            "lat": lat,
            "metadata": metadata,
            "site_tier": site_tier,
            "prefer_spec_key": prefer_spec_key,
            "prefer_spec_val": prefer_spec_val,
        }
        assets.append(rec)

        src_choices = [
            ("gnss_field", rng.uniform(1.2, 5.0), rng.uniform(0.92, 0.99)),
            ("otdr_calc", rng.uniform(15.0, 80.0), rng.uniform(0.80, 0.92)),
            ("cad_import", rng.uniform(5.0, 25.0), rng.uniform(0.82, 0.94)),
            ("manual_survey", rng.uniform(10.0, 50.0), rng.uniform(0.75, 0.90)),
            ("snmp_syslocation", rng.uniform(150.0, 1200.0), rng.uniform(0.40, 0.65)),
            ("inferred", rng.uniform(500.0, 5000.0), rng.uniform(0.25, 0.55)),
        ]
        src, acc, conf = rng.choice(src_choices[:4] if site_tier == "core" else src_choices)
        provenances.append({
            "asset_ext_id": ext_id,
            "source_type": src,
            "accuracy_m": round(acc, 2),
            "confidence": round(conf, 2),
            "evidence_ref": f"survey_{scale}_{ext_id.lower()}",
        })
        if rng.random() < 0.30:
            provenances.append({
                "asset_ext_id": ext_id,
                "source_type": "snmp_syslocation",
                "accuracy_m": round(rng.uniform(200.0, 1500.0), 2),
                "confidence": round(rng.uniform(0.35, 0.60), 2),
                "evidence_ref": f"snmp_poll_{ext_id.lower()}",
            })

        if atype not in ("site", "power_system", "generator_cooling", "rf_subsystem"):
            for proto, alg, bits, status, sev, rem in rng.sample(CRYPTO_PROFILES, k=rng.randint(1, 3)):
                cryptos.append({
                    "asset_ext_id": ext_id,
                    "protocol": proto,
                    "algorithm": alg,
                    "key_size_bits": bits if bits > 0 else None,
                    "pqc_status": status,
                    "severity": sev,
                    "remediation": rem,
                })
        return rec

    # 1. Core Data Centers & Multi-Orbit Teleports (all critical families)
    core_defs = [
        ("CORE-01", "Core-DC-Alpha", 11.5021, 3.8480, False),
        ("CORE-02", "Core-DC-Beta", 9.7679, 4.0511, False),
        ("CORE-03", "Teleport-Gamma", 11.3910, 3.9240, True),
        ("CORE-04", "Coastal-Hub-Delta", 9.9070, 2.9370, True),
    ]
    core_routers: list[dict] = []
    core_dwdm: list[dict] = []
    core_qkd: list[dict] = []
    teleport_vsats: list[dict] = []
    mobile_cores: list[dict] = []

    for code, name, lon, lat, is_tp in core_defs:
        add_asset(f"SITE-{code}", name, "site", lon, lat, {"tier": "core", "teleport": is_tp}, "core")
        r1 = add_asset(f"RTR-{code}-A", f"{name}-Rtr-A", "router", lon, lat, {"tier": "core", "role": "PE"}, "core", "tier", "core")
        r2 = add_asset(f"RTR-{code}-B", f"{name}-Rtr-B", "router", lon, lat, {"tier": "core", "role": "P"}, "core", "tier", "core")
        core_routers.append(r1)
        dwdm = add_asset(f"DWDM-{code}-01", f"{name}-Optical-OLS", "dwdm_otn", lon, lat, {"tier": "core", "channels": 96}, "core", "tier", "core")
        core_dwdm.append(dwdm)
        qkd = add_asset(f"QKD-{code}-01", f"{name}-Crypto-HSM-QKD", "hsm_qkd", lon, lat, {"tier": "core", "etsi_014": True}, "core")
        core_qkd.append(qkd)
        mc = add_asset(f"MCORE-{code}-01", f"{name}-Mobile-Core", "mobile_core", lon, lat, {"tier": "core"}, "core")
        mobile_cores.append(mc)

        add_asset(f"SW-{code}-01", f"{name}-Spine-SW-A", "switch", lon, lat, {"tier": "core"}, "core")
        add_asset(f"SW-{code}-02", f"{name}-Spine-SW-B", "switch", lon, lat, {"tier": "core"}, "core")
        add_asset(f"FW-{code}-01", f"{name}-Edge-FW", "firewall", lon, lat, {"tier": "core", "ha": True}, "core")
        add_asset(f"ADC-{code}-01", f"{name}-ADC-DDI", "load_balancer", lon, lat, {"tier": "core"}, "core")
        add_asset(f"SDW-{code}-01", f"{name}-SDWAN-Hub", "sdwan_wlan", lon, lat, {"tier": "core"}, "core")
        add_asset(f"SRV-{code}-01", f"{name}-NMS-Srv", "server", lon, lat, {"role": "collector"}, "core")
        add_asset(f"SAN-{code}-01", f"{name}-SAN-Array", "storage_san", lon, lat, {"role": "telemetry_archive"}, "core")
        add_asset(f"AI-{code}-01", f"{name}-Sovereign-AI", "ai_endpoint", lon, lat, {"offline_only": True}, "core")
        add_asset(f"PWR-{code}-01", f"{name}-Power-Plant", "power_system", lon, lat, {"grid_backed": True, "autonomy_h": rng.randint(12, 24)}, "core")
        add_asset(f"GEN-{code}-01", f"{name}-Genset-Cooling", "generator_cooling", lon, lat, {"fuel_autonomy_h": 72}, "core")
        add_asset(f"OT-{code}-01", f"{name}-Env-PDU-Monitor", "ot_scada_rtu", lon, lat, {"role": "dcim_telemetry"}, "core")

        if is_tp:
            for gw_idx in range(1, 5):
                vt = add_asset(
                    f"VSAT-{code}-GW{gw_idx}", f"{name}-Sat-GW-{gw_idx}", "vsat_terminal", lon, lat,
                    {"role": "gateway", "band": rng.choice(["C", "Ku", "Ka"])}, "core", "role", "gateway"
                )
                teleport_vsats.append(vt)
            for rf_idx in range(1, 5):
                add_asset(
                    f"RF-{code}-0{rf_idx}", f"{name}-RF-Chain-{rf_idx}", "rf_subsystem", lon, lat,
                    {"role": "teleport_rf"}, "core"
                )

        links.append({
            "external_id": f"LNK-CORE-XC-{code}",
            "name": f"Core-XC-{code}",
            "link_type": "fiber",
            "src": r1["external_id"],
            "dst": r2["external_id"],
            "capacity_mbps": 400000.0,
            "length_km": 0.25,
            "srlg_group": f"SRLG-DC-{code}",
            "pts": [(r1["lon"], r1["lat"]), (r2["lon"], r2["lat"])],
            "metadata": {"span": "intra_dc"},
        })

    # Core DWDM + Fiber + QKD spans (with intentional SRLG traps)
    core_pairs = [
        (0, 1, "SRLG-AXIS-WEST-BRIDGE", "dwdm_optical"),
        (1, 3, "SRLG-AXIS-COAST", "dwdm_optical"),
        (3, 2, "SRLG-AXIS-SOUTH", "dwdm_optical"),
        (2, 0, "SRLG-AXIS-NORTH", "fiber"),
        (0, 3, "SRLG-AXIS-WEST-BRIDGE", "fiber"),
    ]
    for idx, (i, j, srlg, ltype) in enumerate(core_pairs, start=1):
        a, b = (core_dwdm[i], core_dwdm[j]) if ltype == "dwdm_optical" else (core_routers[i], core_routers[j])
        pts = make_polyline(a["lon"], a["lat"], b["lon"], b["lat"], bends=3, rng=rng)
        links.append({
            "external_id": f"LNK-BB-{idx:02d}",
            "name": f"Backbone-{ltype.upper()}-{idx:02d}",
            "link_type": ltype,
            "src": a["external_id"],
            "dst": b["external_id"],
            "capacity_mbps": 800000.0 if ltype == "dwdm_optical" else 100000.0,
            "length_km": polyline_length_km(pts),
            "srlg_group": srlg,
            "pts": pts,
            "metadata": {"fiber_type": "G.652D", "attenuation_db_km": 0.22},
        })

    # Metro QKD optical channel between CORE-01 and Teleport CORE-03 (~18 km)
    q_pts = [(core_qkd[0]["lon"], core_qkd[0]["lat"]), (core_qkd[2]["lon"], core_qkd[2]["lat"])]
    links.append({
        "external_id": "LNK-QKD-METRO-01",
        "name": "QKD-Quantum-Channel-Alpha-Gamma",
        "link_type": "qkd_optical",
        "src": core_qkd[0]["external_id"],
        "dst": core_qkd[2]["external_id"],
        "capacity_mbps": 1.0,
        "length_km": polyline_length_km(q_pts),
        "srlg_group": "SRLG-AXIS-NORTH",
        "pts": q_pts,
        "metadata": {"protocol": "BB84", "key_rate_kbps": 120},
    })

    # 2. Regional POPs (Aggregation + FTTH + RAN)
    pop_routers: list[dict] = []
    pop_radios: list[dict] = []
    for idx in range(1, 4 * mult + 1):
        lon = round(rng.uniform(8.8, 15.2), 5)
        lat = round(rng.uniform(2.5, 10.5), 5)
        code = f"POP-{idx:03d}"
        add_asset(f"SITE-{code}", f"Regional-{code}", "site", lon, lat, {"tier": "aggregation"}, "aggregation")
        rtr = add_asset(f"RTR-{code}", f"Rtr-{code}", "router", lon, lat, {"tier": "aggregation"}, "aggregation")
        add_asset(f"SW-{code}", f"Sw-{code}", "switch", lon, lat, {"tier": "aggregation"}, "aggregation")
        add_asset(f"FW-{code}", f"Fw-{code}", "firewall", lon, lat, {"tier": "aggregation"}, "aggregation")
        add_asset(f"SDW-{code}", f"WLAN-{code}", "sdwan_wlan", lon, lat, {"tier": "aggregation"}, "aggregation")
        add_asset(f"DWDM-{code}", f"Metro-OTN-{code}", "dwdm_otn", lon, lat, {"tier": "aggregation"}, "aggregation")
        rad = add_asset(f"MW-{code}", f"Radio-{code}", "microwave_radio", lon, lat, {"tier": "aggregation"}, "aggregation")
        olt = add_asset(f"OLT-{code}", f"OLT-{code}", "olt", lon, lat, {"subscribers": rng.randint(200, 1800)}, "aggregation")
        ont = add_asset(f"ONT-{code}", f"Sub-ONT-{code}", "ont_cpe", round(lon + 0.02, 5), round(lat + 0.01, 5), {"tier": "access"}, "access")
        ran = add_asset(f"RAN-{code}", f"gNodeB-{code}", "ran_base_station", lon, lat, {"cells": 3}, "aggregation")
        add_asset(f"SRV-{code}", f"Edge-Srv-{code}", "server", lon, lat, {"role": "probe"}, "aggregation")
        add_asset(f"PWR-{code}", f"Pwr-{code}", "power_system", lon, lat, {"grid_backed": rng.choice([True, False]), "autonomy_h": rng.randint(4, 18)}, "aggregation")
        add_asset(f"GEN-{code}", f"Gen-{code}", "generator_cooling", lon, lat, {"role": "backup_power"}, "aggregation")
        add_asset(f"OT-{code}", f"RTU-{code}", "ot_scada_rtu", lon, lat, {"role": "site_alarms"}, "aggregation")
        pop_routers.append(rtr)
        pop_radios.append(rad)

        primary_core = min(core_routers, key=lambda c: haversine_km(lon, lat, c["lon"], c["lat"]))
        backup_core = rng.choice([c for c in core_routers if c["external_id"] != primary_core["external_id"]])

        pts1 = make_polyline(rtr["lon"], rtr["lat"], primary_core["lon"], primary_core["lat"], bends=2, rng=rng)
        srlg_pri = f"SRLG-DUCT-SHARED-{(idx % 3) + 1}" if idx % 3 == 0 else f"SRLG-POP-{idx:03d}-PRI"
        links.append({
            "external_id": f"LNK-POP-FIB-{idx:03d}-A",
            "name": f"POP-{idx:03d}-Primary-Fiber",
            "link_type": "fiber",
            "src": rtr["external_id"],
            "dst": primary_core["external_id"],
            "capacity_mbps": 10000.0,
            "length_km": polyline_length_km(pts1),
            "srlg_group": srlg_pri,
            "pts": pts1,
            "metadata": {"role": "primary"},
        })

        pts2 = make_polyline(rtr["lon"], rtr["lat"], backup_core["lon"], backup_core["lat"], bends=1, rng=rng)
        links.append({
            "external_id": f"LNK-POP-WAN-{idx:03d}-B",
            "name": f"POP-{idx:03d}-Overlay-WAN",
            "link_type": "wan_logical",
            "src": rtr["external_id"],
            "dst": backup_core["external_id"],
            "capacity_mbps": 2000.0,
            "length_km": polyline_length_km(pts2),
            "srlg_group": srlg_pri if idx % 4 == 0 else f"SRLG-POP-{idx:03d}-BKP",
            "pts": pts2,
            "metadata": {"overlay": "IPsec-BGP"},
        })

        # PON access + Mobile backhaul links
        pon_pts = [(olt["lon"], olt["lat"]), (ont["lon"], ont["lat"])]
        links.append({
            "external_id": f"LNK-PON-{idx:03d}",
            "name": f"FTTH-PON-{idx:03d}",
            "link_type": "pon_ftth",
            "src": olt["external_id"],
            "dst": ont["external_id"],
            "capacity_mbps": 10000.0,
            "length_km": polyline_length_km(pon_pts),
            "srlg_group": f"SRLG-PON-{idx:03d}",
            "pts": pon_pts,
            "metadata": {"split_ratio": "1:64"},
        })

        target_mc = rng.choice(mobile_cores)
        bh_pts = [(ran["lon"], ran["lat"]), (target_mc["lon"], target_mc["lat"])]
        links.append({
            "external_id": f"LNK-MOB-{idx:03d}",
            "name": f"RAN-Backhaul-{idx:03d}",
            "link_type": "mobile_backhaul",
            "src": ran["external_id"],
            "dst": target_mc["external_id"],
            "capacity_mbps": 10000.0,
            "length_km": polyline_length_km(bh_pts),
            "srlg_group": srlg_pri,
            "pts": bh_pts,
            "metadata": {"interface": "N2/N3"},
        })

    # 3. Remote / Enclaved Sites (Microwave + Multi-Orbit VSAT + RF + Solar)
    for idx in range(1, 6 * mult + 1):
        lon = round(rng.uniform(8.6, 15.8), 5)
        lat = round(rng.uniform(2.1, 11.8), 5)
        code = f"REM-{idx:03d}"
        add_asset(f"SITE-{code}", f"Remote-Site-{code}", "site", lon, lat, {"tier": "access", "off_grid": True}, "access")
        add_asset(f"RTR-{code}", f"CPE-Rtr-{code}", "router", lon, lat, {"tier": "access"}, "access")
        mw = add_asset(f"MW-{code}", f"Remote-MW-{code}", "microwave_radio", lon, lat, {"tier": "access"}, "access")
        vsat = add_asset(
            f"VSAT-{code}", f"Remote-VSAT-{code}", "vsat_terminal", lon, lat,
            {"role": "remote", "antenna_m": rng.choice([0.98, 1.2, 1.8, 2.4])}, "access", "role", "remote"
        )
        add_asset(f"RF-{code}", f"Remote-BUC-LNB-{code}", "rf_subsystem", lon, lat, {"role": "remote_rf"}, "access")
        add_asset(f"PWR-{code}", f"Solar-Pwr-{code}", "power_system", lon, lat, {"grid_backed": False, "solar_kwp": round(rng.uniform(3.0, 12.0), 1)}, "access")
        add_asset(f"OT-{code}", f"OOB-Probe-{code}", "ot_scada_rtu", lon, lat, {"role": "solar_telemetry"}, "access")

        nearest_pop_mw = min(pop_radios, key=lambda p: haversine_km(lon, lat, p["lon"], p["lat"]))
        hop_km = haversine_km(mw["lon"], mw["lat"], nearest_pop_mw["lon"], nearest_pop_mw["lat"])
        links.append({
            "external_id": f"LNK-MW-{idx:03d}",
            "name": f"Microwave-Hop-{idx:03d}",
            "link_type": "microwave",
            "src": mw["external_id"],
            "dst": nearest_pop_mw["external_id"],
            "capacity_mbps": float(rng.choice([500, 1000, 2000, 4000])),
            "length_km": hop_km,
            "srlg_group": f"SRLG-RF-{idx:03d}",
            "pts": [(mw["lon"], mw["lat"]), (nearest_pop_mw["lon"], nearest_pop_mw["lat"])],
            "metadata": {"itu_p530_avail_pct": round(rng.uniform(99.90, 99.995), 3)},
        })

        gw = rng.choice(teleport_vsats)
        links.append({
            "external_id": f"LNK-SAT-{idx:03d}",
            "name": f"Sat-Backhaul-{idx:03d}",
            "link_type": "AUTO_SAT",
            "src": vsat["external_id"],
            "dst": gw["external_id"],
            "capacity_mbps": 250.0,
            "length_km": None,
            "srlg_group": "AUTO_SAT_SRLG",
            "pts": [(vsat["lon"], vsat["lat"]), (gw["lon"], gw["lat"])],
            "metadata": {"cn0_margin_db": round(rng.uniform(2.5, 8.5), 1)},
        })

    # 4. IPOE Audit Logs
    actors = ["qordex-cli-local", "qordex-agent-ollama", "netops-lead", "secops-auditor"]
    policies = ["ROE-AUDIT-2026-01", "POL-PQC-SCAN-02", "POL-DRYRUN-CLAB-03", "POL-CHANGE-STRICT-04"]
    actions = ["audit_scan", "cbom_inventory", "srlg_analysis", "dry_run", "human_approval", "remediation"]
    outcomes = ["allowed", "allowed", "dry_run_ok", "dry_run_ok", "denied", "failed"]

    log_count = 40 if scale == "small" else (120 if scale == "medium" else 300)
    for i in range(1, log_count + 1):
        target = rng.choice(assets)["external_id"]
        action = rng.choice(actions)
        outcome = rng.choice(outcomes)
        ev_hash = "sha256:" + hashlib.sha256(f"{i}:{target}:{action}:{outcome}".encode()).hexdigest()
        ipoe_logs.append({
            "actor_identity": rng.choice(actors),
            "policy_ref": rng.choice(policies),
            "action_type": action,
            "target_ref": target,
            "outcome": outcome,
            "evidence_hash": ev_hash,
            "details": {"seq": i, "scale": scale, "approval_required": action == "remediation"},
        })

    # Render SQL selecting hardware dynamically from hardware_catalog
    out: list[str] = [
        f"-- Qordex Catalog-Driven Synthetic Seed (scale={scale}, seed={seed})",
        "-- Picks hardware deterministically from hardware_catalog (curated + NetBox library)",
        "BEGIN;",
    ]
    if reset:
        out.append("TRUNCATE TABLE ipoe_audit_log, crypto_findings, location_provenance, links, assets RESTART IDENTITY CASCADE;")

    for a in assets:
        if a["asset_type"] == "site":
            out.append(
                "INSERT INTO assets (external_id, name, asset_type, model, h3_index, geom, metadata) VALUES ("
                f"{sql_str(a['external_id'])}, {sql_str(a['name'])}, 'site', {sql_str(a['site_tier'])}, "
                f"{h3_sql(a)}, ST_SetSRID(ST_MakePoint({a['lon']}, {a['lat']}), 4326), {sql_json(a['metadata'])}"
                ") ON CONFLICT (external_id) DO NOTHING;"
            )
        else:
            seed_key = f"{seed}:{a['external_id']}"
            order_clause = f"md5({sql_str(seed_key)} || ':' || hc.id::text)"
            if a["prefer_spec_key"] and a["prefer_spec_val"]:
                order_clause = (
                    f"CASE WHEN hc.specs->>{sql_str(a['prefer_spec_key'])} = {sql_str(a['prefer_spec_val'])} "
                    f"THEN 0 ELSE 1 END, {order_clause}"
                )
            ip_sql = f"{sql_str(a['mgmt_ip'])}::inet"
            out.append(
                "INSERT INTO assets (external_id, name, asset_type, catalog_id, vendor, model, os_version, mgmt_ip, h3_index, geom, metadata) "
                f"SELECT {sql_str(a['external_id'])}, {sql_str(a['name'])}, {sql_str(a['asset_type'])}, "
                "hc.id, hc.vendor, hc.model, COALESCE(hc.default_os, 'Vendor-OS'), "
                f"{ip_sql}, {h3_sql(a)}, ST_SetSRID(ST_MakePoint({a['lon']}, {a['lat']}), 4326), {sql_json(a['metadata'])} "
                f"FROM (SELECT id, vendor, model, default_os FROM hardware_catalog WHERE category_code = {sql_str(a['asset_type'])} "
                f"ORDER BY {order_clause} LIMIT 1) hc "
                "ON CONFLICT (external_id) DO NOTHING;"
            )

    for lnk in links:
        pts_sql = ", ".join(f"ST_MakePoint({lon}, {lat})" for lon, lat in lnk["pts"])
        len_sql = "NULL" if lnk["length_km"] is None else str(lnk["length_km"])
        if lnk["link_type"] == "AUTO_SAT":
            out.append(
                "INSERT INTO links (external_id, name, link_type, src_asset_id, dst_asset_id, capacity_mbps, length_km, srlg_group, geom, metadata) "
                f"SELECT {sql_str(lnk['external_id'])}, {sql_str(lnk['name'])}, "
                "CASE "
                "  WHEN lower(src.vendor || ' ' || src.model) ~ '(starlink|oneweb|leo|kymeta|intellian|hl1120)' THEN 'vsat_leo' "
                "  WHEN lower(src.vendor || ' ' || src.model) ~ '(o3b|mpower|mdm5010|aquarius|iq 800)' THEN 'vsat_meo' "
                "  ELSE 'vsat_geo' "
                "END, "
                "src.id, dst.id, "
                "CASE "
                "  WHEN lower(src.vendor || ' ' || src.model) ~ '(starlink|oneweb|leo|kymeta|intellian|hl1120)' THEN 250.0 "
                "  WHEN lower(src.vendor || ' ' || src.model) ~ '(o3b|mpower|mdm5010|aquarius|iq 800)' THEN 350.0 "
                "  ELSE 50.0 "
                "END, "
                "NULL, "
                "CASE "
                "  WHEN lower(src.vendor || ' ' || src.model) ~ '(starlink|oneweb|leo|kymeta|intellian|hl1120)' THEN 'SRLG-VSAT-LEO' "
                "  WHEN lower(src.vendor || ' ' || src.model) ~ '(o3b|mpower|mdm5010|aquarius|iq 800)' THEN 'SRLG-VSAT-MEO' "
                "  ELSE 'SRLG-VSAT-GEO' "
                "END, "
                f"ST_SetSRID(ST_MakeLine(ARRAY[{pts_sql}]), 4326), "
                f"{sql_json(lnk['metadata'])} || jsonb_build_object('modem', src.vendor || ' ' || src.model) "
                f"FROM assets src, assets dst "
                f"WHERE src.external_id = {sql_str(lnk['src'])} AND dst.external_id = {sql_str(lnk['dst'])} "
                "ON CONFLICT (external_id) DO NOTHING;"
            )
        else:
            out.append(
                "INSERT INTO links (external_id, name, link_type, src_asset_id, dst_asset_id, capacity_mbps, length_km, srlg_group, geom, metadata) VALUES ("
                f"{sql_str(lnk['external_id'])}, {sql_str(lnk['name'])}, {sql_str(lnk['link_type'])}, "
                f"(SELECT id FROM assets WHERE external_id = {sql_str(lnk['src'])}), "
                f"(SELECT id FROM assets WHERE external_id = {sql_str(lnk['dst'])}), "
                f"{lnk['capacity_mbps']}, {len_sql}, {sql_str(lnk['srlg_group'])}, "
                f"ST_SetSRID(ST_MakeLine(ARRAY[{pts_sql}]), 4326), {sql_json(lnk['metadata'])}"
                ") ON CONFLICT (external_id) DO NOTHING;"
            )

    for p in provenances:
        out.append(
            "INSERT INTO location_provenance (asset_id, source_type, accuracy_m, confidence, evidence_ref) "
            f"SELECT id, {sql_str(p['source_type'])}, {p['accuracy_m']}, {p['confidence']}, {sql_str(p['evidence_ref'])} "
            f"FROM assets WHERE external_id = {sql_str(p['asset_ext_id'])};"
        )

    for c in cryptos:
        bits_sql = "NULL" if c["key_size_bits"] is None else str(c["key_size_bits"])
        out.append(
            "INSERT INTO crypto_findings (asset_id, protocol, algorithm, key_size_bits, pqc_status, severity, remediation, raw_evidence) "
            f"SELECT id, {sql_str(c['protocol'])}, {sql_str(c['algorithm'])}, {bits_sql}, "
            f"{sql_str(c['pqc_status'])}, {sql_str(c['severity'])}, {sql_str(c['remediation'])}, "
            "jsonb_build_object('asset_type', asset_type, 'vendor', vendor, 'model', model, 'scanner', 'qordex-cbom-sim') "
            f"FROM assets WHERE external_id = {sql_str(c['asset_ext_id'])};"
        )

    for log in ipoe_logs:
        out.append(
            "INSERT INTO ipoe_audit_log (actor_identity, policy_ref, action_type, target_ref, outcome, evidence_hash, details) VALUES ("
            f"{sql_str(log['actor_identity'])}, {sql_str(log['policy_ref'])}, {sql_str(log['action_type'])}, "
            f"{sql_str(log['target_ref'])}, {sql_str(log['outcome'])}, {sql_str(log['evidence_hash'])}, {sql_json(log['details'])});"
        )

    out.append("COMMIT;")
    stats = {
        "assets_planned": len(assets),
        "links_planned": len(links),
        "location_provenance": len(provenances),
        "crypto_findings": len(cryptos),
        "ipoe_audit_log": len(ipoe_logs),
    }
    return "\n".join(out) + "\n", stats


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate catalog-driven Qordex PostGIS seed SQL.")
    parser.add_argument("--scale", choices=SCALES.keys(), default="large")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--no-reset", action="store_true")
    parser.add_argument("--out", type=Path, default=Path("data/synthetic/002_seed_synthetic.sql"))
    args = parser.parse_args()

    sql_text, stats = generate(scale=args.scale, seed=args.seed, reset=not args.no_reset)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(sql_text, encoding="utf-8")
    print(f"Generated {args.out} ({args.scale}): {stats}")


if __name__ == "__main__":
    main()
