#!/usr/bin/env python3
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import logging
import os
import re
import sys
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, List, Optional, Tuple

import requests
import yaml
from pysnmp.hlapi.v3arch.asyncio import (
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    walk_cmd,
    usm3DESEDEPrivProtocol,
    usmAesCfb128Protocol,
    usmAesCfb192Protocol,
    usmAesCfb256Protocol,
    usmDESPrivProtocol,
    usmHMACMD5AuthProtocol,
    usmHMACSHAAuthProtocol,
    usmNoAuthProtocol,
    usmNoPrivProtocol,
)

LOG = logging.getLogger("cdp-netbox-sync")

# OIDs used by the script.
IF_NAME_OID = "1.3.6.1.2.1.31.1.1.1.1"
IF_DESCR_OID = "1.3.6.1.2.1.2.2.1.2"
CDP_INTERFACE_NAME_OID = "1.3.6.1.4.1.9.9.23.1.1.1.1.6"
CDP_CACHE_DEVICE_ID_OID = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
CDP_CACHE_DEVICE_PORT_OID = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"

INTERFACE_PREFIXES: List[Tuple[str, str]] = [
    ("TwentyFiveGigE", "TwentyFiveGigE"),
    ("Twe", "TwentyFiveGigE"),
    ("HundredGigE", "HundredGigE"),
    ("Hu", "HundredGigE"),
    ("FortyGigabitEthernet", "FortyGigabitEthernet"),
    ("Fo", "FortyGigabitEthernet"),
    ("TenGigabitEthernet", "TenGigabitEthernet"),
    ("Te", "TenGigabitEthernet"),
    ("GigabitEthernet", "GigabitEthernet"),
    ("Gi", "GigabitEthernet"),
    ("FastEthernet", "FastEthernet"),
    ("Fa", "FastEthernet"),
    ("TwoGigabitEthernet", "TwoGigabitEthernet"),
    ("Two", "TwoGigabitEthernet"),
    ("Ethernet", "Ethernet"),
    ("Eth", "Ethernet"),
    ("Port-channel", "Port-channel"),
    ("Po", "Port-channel"),
    ("Loopback", "Loopback"),
    ("Lo", "Loopback"),
    ("Vlan", "Vlan"),
    ("Vl", "Vlan"),
    ("Tunnel", "Tunnel"),
    ("Tu", "Tunnel"),
    ("MgmtEth", "MgmtEth"),
    ("mgmt", "mgmt"),
]

AUTH_PROTOCOLS = {
    "NONE": usmNoAuthProtocol,
    "MD5": usmHMACMD5AuthProtocol,
    "SHA": usmHMACSHAAuthProtocol,
    "SHA1": usmHMACSHAAuthProtocol,
}

PRIV_PROTOCOLS = {
    "NONE": usmNoPrivProtocol,
    "DES": usmDESPrivProtocol,
    "3DES": usm3DESEDEPrivProtocol,
    "AES": usmAesCfb128Protocol,
    "AES128": usmAesCfb128Protocol,
    "AES192": usmAesCfb192Protocol,
    "AES256": usmAesCfb256Protocol,
}


class SyncError(Exception):
    pass


@dataclass(frozen=True)
class NeighborRecord:
    local_ifindex: int
    local_interface_name: str
    remote_device_id: str
    remote_port_name: str


@dataclass
class SnmpSettings:
    username: str
    security_level: str
    auth_protocol: str
    auth_password: str
    priv_protocol: str
    priv_password: str


@dataclass(frozen=True)
class CableTarget:
    local_device_name: str
    local_interface_id: int
    local_interface_name: str
    remote_device_name: str
    remote_interface_id: int
    remote_interface_name: str


class NetBoxClient:
    def __init__(self, base_url: str, token: str, verify_ssl: bool = True, timeout: int = 30):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Token {token}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
        )
        self.session.verify = verify_ssl
        self._interfaces_cache: Dict[int, Dict[str, Any]] = {}
        self._device_interfaces_index: Dict[int, Dict[str, Dict[str, Any]]] = {}
        self._cables_cache: Dict[int, Dict[str, Any]] = {}
        self._cable_status_choices_cache: Optional[List[Dict[str, str]]] = None

    def _url(self, path: str) -> str:
        return f"{self.base_url}/api/{path.lstrip('/')}"

    def _request(self, method: str, path: str, **kwargs: Any) -> requests.Response:
        response = self.session.request(method, self._url(path), timeout=self.timeout, **kwargs)
        if not response.ok:
            body = response.text[:1000]
            raise SyncError(f"NetBox {method} {path} failed: HTTP {response.status_code}: {body}")
        return response

    def paginate(self, path: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        url = self._url(path)
        results: List[Dict[str, Any]] = []
        current_params = dict(params or {})
        current_params.setdefault("limit", 100)

        while url:
            response = self.session.get(url, params=current_params, timeout=self.timeout)
            if not response.ok:
                body = response.text[:1000]
                raise SyncError(f"NetBox GET {url} failed: HTTP {response.status_code}: {body}")
            payload = response.json()
            batch = payload.get("results", [])
            if not isinstance(batch, list):
                raise SyncError(f"Unexpected NetBox response structure for {url}")
            results.extend(batch)
            url = payload.get("next")
            current_params = {}
        return results

    def get_all_devices(self) -> List[Dict[str, Any]]:
        return self.paginate("dcim/devices/")

    def get_device_interfaces(self, device_id: int) -> Dict[str, Dict[str, Any]]:
        if device_id in self._device_interfaces_index:
            return self._device_interfaces_index[device_id]

        items = self.paginate("dcim/interfaces/", params={"device_id": device_id})
        index: Dict[str, Dict[str, Any]] = {}
        for item in items:
            item_id = item["id"]
            self._interfaces_cache[item_id] = item
            canonical = canonical_interface_name(item.get("name", ""))
            if canonical:
                index[canonical] = item
        self._device_interfaces_index[device_id] = index
        return index

    def get_interface(self, interface_id: int) -> Optional[Dict[str, Any]]:
        return self._interfaces_cache.get(interface_id)

    def get_cable(self, cable_id: int) -> Dict[str, Any]:
        if cable_id in self._cables_cache:
            return self._cables_cache[cable_id]

        response = self._request("GET", f"dcim/cables/{cable_id}/")
        cable = response.json()
        self._cache_cable(cable)
        return cable

    def get_cable_status_choices(self) -> List[Dict[str, str]]:
        if self._cable_status_choices_cache is not None:
            return self._cable_status_choices_cache

        choices: List[Dict[str, str]] = []
        try:
            response = self.session.options(self._url("dcim/cables/"), timeout=self.timeout)
            if response.ok:
                payload = response.json()
                status_meta = ((payload.get("actions") or {}).get("POST") or {}).get("status") or {}
                raw_choices = status_meta.get("choices") or []
                for item in raw_choices:
                    if not isinstance(item, dict):
                        continue
                    normalized = {
                        "value": str(item.get("value", "") or "").strip(),
                        "label": str(item.get("label", "") or "").strip(),
                        "display_name": str(item.get("display_name", "") or "").strip(),
                    }
                    if normalized["value"] or normalized["label"] or normalized["display_name"]:
                        choices.append(normalized)
            else:
                LOG.warning(
                    "NetBox OPTIONS dcim/cables/ returned HTTP %s; cable status auto-detection unavailable",
                    response.status_code,
                )
        except Exception as exc:
            LOG.warning("Could not read cable status choices from NetBox OPTIONS: %s", exc)

        self._cable_status_choices_cache = choices
        return choices

    def resolve_cable_status(self, requested_status: Optional[str]) -> Optional[str]:
        requested = str(requested_status or "").strip()
        desired = requested or "connected"
        desired_lower = desired.lower()

        choices = self.get_cable_status_choices()
        if not choices:
            return desired

        def normalize(value: str) -> str:
            return str(value or "").strip().lower()

        def choice_values(choice: Dict[str, str]) -> List[str]:
            values: List[str] = []
            for key in ("value", "label", "display_name"):
                normalized = normalize(choice.get(key, ""))
                if normalized:
                    values.append(normalized)
            return values

        aliases: List[str] = []
        if desired_lower:
            aliases.append(desired_lower)
        if desired_lower in {"connected", "подключен", "подключён"} or not requested:
            aliases.extend(["connected", "подключен", "подключён", "active"])

        seen: set[str] = set()
        ordered_aliases: List[str] = []
        for alias in aliases:
            if alias and alias not in seen:
                seen.add(alias)
                ordered_aliases.append(alias)

        for alias in ordered_aliases:
            for choice in choices:
                if alias in choice_values(choice):
                    return choice.get("value") or choice.get("label") or choice.get("display_name")

        fallback = choices[0].get("value") or choices[0].get("label") or choices[0].get("display_name")
        LOG.warning(
            "Requested cable status '%s' was not found in NetBox choices; using '%s' instead",
            desired,
            fallback,
        )
        return fallback

    def create_cable(self, interface_a_id: int, interface_b_id: int, status: Optional[str], label: str) -> Dict[str, Any]:
        payload = {
            "a_terminations": [{"object_type": "dcim.interface", "object_id": interface_a_id}],
            "b_terminations": [{"object_type": "dcim.interface", "object_id": interface_b_id}],
            "label": label,
        }
        resolved_status = self.resolve_cable_status(status)
        if resolved_status:
            payload["status"] = resolved_status

        try:
            response = self._request("POST", "dcim/cables/", json=payload)
            cable = response.json()
            self._cache_cable(cable)
            return cable
        except SyncError as exc:
            if payload.get("status") and '"status"' in str(exc) and 'valid choice' in str(exc):
                bad_status = payload.pop("status", None)
                LOG.warning(
                    "NetBox rejected cable status '%s'; retrying cable creation without explicit status",
                    bad_status,
                )
                response = self._request("POST", "dcim/cables/", json=payload)
                cable = response.json()
                self._cache_cable(cable)
                return cable
            raise

    def update_cable(self, cable_id: int, status: Optional[str], label: str) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"label": label}
        resolved_status = self.resolve_cable_status(status)
        if resolved_status:
            payload["status"] = resolved_status

        try:
            response = self._request("PATCH", f"dcim/cables/{cable_id}/", json=payload)
            cable = response.json()
            self._cache_cable(cable)
            return cable
        except SyncError as exc:
            if payload.get("status") and '"status"' in str(exc) and 'valid choice' in str(exc):
                bad_status = payload.pop("status", None)
                LOG.warning(
                    "NetBox rejected cable status '%s'; retrying cable update without explicit status",
                    bad_status,
                )
                response = self._request("PATCH", f"dcim/cables/{cable_id}/", json=payload)
                cable = response.json()
                self._cache_cable(cable)
                return cable
            raise

    def delete_cable(self, cable_id: int) -> bool:
        response = self.session.delete(self._url(f"dcim/cables/{cable_id}/"), timeout=self.timeout)
        if response.status_code == 404:
            self._cables_cache.pop(cable_id, None)
            self.mark_cable_deleted(cable_id)
            LOG.warning("NetBox cable %s was already deleted", cable_id)
            return False
        if not response.ok:
            body = response.text[:1000]
            raise SyncError(f"NetBox DELETE dcim/cables/{cable_id}/ failed: HTTP {response.status_code}: {body}")

        self._cables_cache.pop(cable_id, None)
        self.mark_cable_deleted(cable_id)
        return True

    def mark_interfaces_cabled(self, interface_a_id: int, interface_b_id: int, cable: Dict[str, Any], label: str) -> None:
        cable_id = cable.get("id")
        if not cable_id:
            return
        brief_cable = {"id": cable_id, "label": cable.get("label", label)}
        for interface_id in (interface_a_id, interface_b_id):
            interface_obj = self._interfaces_cache.get(interface_id)
            if interface_obj is not None:
                interface_obj["cable"] = dict(brief_cable)

    def mark_cable_deleted(self, cable_id: int) -> None:
        for interface_obj in self._interfaces_cache.values():
            if get_interface_cable_id(interface_obj) == cable_id:
                interface_obj["cable"] = None

    def _cache_cable(self, cable: Dict[str, Any]) -> None:
        cable_id = cable.get("id")
        if cable_id is None:
            return
        try:
            self._cables_cache[int(cable_id)] = cable
        except (TypeError, ValueError):
            return


class DeviceResolver:
    def __init__(self, devices: Iterable[Dict[str, Any]]):
        self.devices = list(devices)
        self.by_exact_name: Dict[str, Dict[str, Any]] = {}
        for device in self.devices:
            name = normalize_device_name(device.get("name", ""))
            if not name:
                continue
            self.by_exact_name[name] = device

    def resolve(self, raw_name: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        normalized = normalize_device_name(raw_name)
        if not normalized:
            return None, "empty neighbor name"

        exact = self.by_exact_name.get(normalized)
        if exact:
            return exact, None

        return None, f"neighbor '{raw_name}' not found in NetBox"


class PairRegistry:
    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._pairs: set[Tuple[int, int]] = set()
        self._interface_ids: set[int] = set()

    async def reserve(self, a: int, b: int) -> str:
        key = tuple(sorted((a, b)))
        async with self._lock:
            if key in self._pairs:
                return "pair_seen"
            if a in self._interface_ids or b in self._interface_ids:
                return "interface_seen"
            self._pairs.add(key)
            self._interface_ids.add(a)
            self._interface_ids.add(b)
            return "reserved"

    def pairs(self) -> set[Tuple[int, int]]:
        return set(self._pairs)


def setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def load_config(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as fh:
        config = yaml.safe_load(fh) or {}
    if not isinstance(config, dict):
        raise SyncError("Top-level config must be a YAML mapping")
    return config


def get_schedule_interval_hours(config: Dict[str, Any]) -> Optional[float]:
    schedule_cfg = config.get("schedule", {})
    if schedule_cfg is None:
        return None
    if not isinstance(schedule_cfg, dict):
        raise SyncError("config schedule must be a YAML mapping")

    raw_value = schedule_cfg.get("interval_hours")
    if raw_value in (None, ""):
        return None

    try:
        interval_hours = float(raw_value)
    except (TypeError, ValueError) as exc:
        raise SyncError("config schedule.interval_hours must be a number greater than or equal to 0") from exc

    if interval_hours < 0:
        raise SyncError("config schedule.interval_hours must be a number greater than or equal to 0")
    if interval_hours == 0:
        return None
    return interval_hours


def env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def config_bool(config: Dict[str, Any], name: str, default: bool) -> bool:
    value = config.get(name)
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def get_required_env(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise SyncError(f"Required environment variable {name} is missing or empty")
    return value


def build_snmp_settings() -> SnmpSettings:
    settings = SnmpSettings(
        username=get_required_env("SNMPV3_USERNAME"),
        security_level=os.getenv("SNMPV3_SECURITY_LEVEL", "authPriv").strip() or "authPriv",
        auth_protocol=os.getenv("SNMPV3_AUTH_PROTOCOL", "SHA").strip() or "SHA",
        auth_password=os.getenv("SNMPV3_AUTH_PASSWORD", ""),
        priv_protocol=os.getenv("SNMPV3_PRIV_PROTOCOL", "AES128").strip() or "AES128",
        priv_password=os.getenv("SNMPV3_PRIV_PASSWORD", ""),
    )

    sec = settings.security_level.lower()
    if sec not in {"noauthnopriv", "authnopriv", "authpriv"}:
        raise SyncError("SNMPV3_SECURITY_LEVEL must be one of: noAuthNoPriv, authNoPriv, authPriv")
    if sec in {"authnopriv", "authpriv"} and not settings.auth_password:
        raise SyncError("SNMPV3_AUTH_PASSWORD is required for authNoPriv/authPriv")
    if sec == "authpriv" and not settings.priv_password:
        raise SyncError("SNMPV3_PRIV_PASSWORD is required for authPriv")
    return settings


def build_usm_user_data(settings: SnmpSettings) -> UsmUserData:
    auth_protocol = AUTH_PROTOCOLS.get(settings.auth_protocol.upper())
    if auth_protocol is None:
        supported = ", ".join(sorted(AUTH_PROTOCOLS))
        raise SyncError(f"Unsupported SNMP auth protocol '{settings.auth_protocol}'. Supported: {supported}")

    priv_protocol = PRIV_PROTOCOLS.get(settings.priv_protocol.upper())
    if priv_protocol is None:
        supported = ", ".join(sorted(PRIV_PROTOCOLS))
        raise SyncError(f"Unsupported SNMP privacy protocol '{settings.priv_protocol}'. Supported: {supported}")

    sec = settings.security_level.lower()
    if sec == "noauthnopriv":
        return UsmUserData(settings.username)
    if sec == "authnopriv":
        return UsmUserData(
            settings.username,
            authKey=settings.auth_password,
            authProtocol=auth_protocol,
        )
    return UsmUserData(
        settings.username,
        authKey=settings.auth_password,
        privKey=settings.priv_password,
        authProtocol=auth_protocol,
        privProtocol=priv_protocol,
    )


def normalize_device_name(value: str) -> str:
    normalized = value.strip().lower().rstrip(".")
    if normalized.startswith("device id: "):
        normalized = normalized.split(":", 1)[1].strip()
    return normalized


def short_hostname(value: str) -> str:
    return value.split(".", 1)[0]


def normalize_oid_str(value: str) -> str:
    normalized = (value or "").strip()
    if normalized.startswith("."):
        normalized = normalized[1:]
    if normalized.startswith("iso."):
        normalized = "1." + normalized[len("iso.") :]
    return normalized


def canonical_interface_name(name: str) -> str:
    value = re.sub(r"\s+", "", (name or "").strip())
    if not value:
        return ""

    for prefix, expanded in INTERFACE_PREFIXES:
        pattern = rf"^{re.escape(prefix)}(?=[A-Za-z0-9/.-])"
        if re.match(pattern, value, flags=re.IGNORECASE):
            value = re.sub(pattern, expanded, value, count=1, flags=re.IGNORECASE)
            break
    return value.lower()


def parse_primary_ip(device: Dict[str, Any]) -> Optional[str]:
    for key in ("primary_ip", "primary_ip4", "primary_ip6"):
        candidate = device.get(key)
        if not candidate:
            continue
        if isinstance(candidate, dict):
            address = candidate.get("address") or candidate.get("display")
        else:
            address = str(candidate)
        if not address:
            continue
        try:
            return str(ipaddress.ip_interface(address).ip)
        except ValueError:
            try:
                return str(ipaddress.ip_address(address))
            except ValueError:
                LOG.warning("Could not parse primary IP '%s' for device %s", address, device.get("name"))
    return None


def interface_has_cable(interface_obj: Optional[Dict[str, Any]]) -> bool:
    if not interface_obj:
        return False
    return bool(interface_obj.get("cable"))


def get_interface_cable_id(interface_obj: Optional[Dict[str, Any]]) -> Optional[int]:
    if not interface_obj:
        return None

    cable_obj = interface_obj.get("cable")
    if not cable_obj:
        return None

    if isinstance(cable_obj, dict):
        raw_id = cable_obj.get("id")
    else:
        raw_id = cable_obj

    try:
        return int(raw_id)
    except (TypeError, ValueError):
        return None


def get_cable_label(cable_obj: Optional[Dict[str, Any]]) -> str:
    if not isinstance(cable_obj, dict):
        return ""
    return str(cable_obj.get("label") or "").strip()


def cable_pair_key(interface_a_id: int, interface_b_id: int) -> Tuple[int, int]:
    return tuple(sorted((interface_a_id, interface_b_id)))


def get_cable_interface_ids(cable: Dict[str, Any]) -> Optional[Tuple[int, int]]:
    interface_ids: List[int] = []
    for side in ("a_terminations", "b_terminations"):
        terminations = cable.get(side) or []
        if isinstance(terminations, dict):
            terminations = [terminations]
        if not isinstance(terminations, list):
            continue

        for termination in terminations:
            if not isinstance(termination, dict):
                continue

            object_type = str(termination.get("object_type") or "").lower()
            raw_id = termination.get("object_id")

            nested_object = termination.get("object")
            if raw_id is None and isinstance(nested_object, dict):
                raw_id = nested_object.get("id")
                nested_url = str(nested_object.get("url") or "").lower()
                if not object_type and "/dcim/interfaces/" in nested_url:
                    object_type = "dcim.interface"

            if object_type and object_type != "dcim.interface":
                continue

            try:
                interface_ids.append(int(raw_id))
            except (TypeError, ValueError):
                continue

    unique_ids = sorted(set(interface_ids))
    if len(unique_ids) != 2:
        return None
    return cable_pair_key(unique_ids[0], unique_ids[1])


def cable_has_label(netbox: NetBoxClient, cable_id: int, cable_ref: Optional[Dict[str, Any]], expected_label: str) -> bool:
    ref_label = get_cable_label(cable_ref)
    if ref_label:
        return ref_label == expected_label

    cable = netbox.get_cable(cable_id)
    return get_cable_label(cable) == expected_label


def device_role_matches(device: Dict[str, Any], expected_roles: set[str]) -> bool:
    role = device.get("role") or {}
    role_name = str(role.get("name", "")).strip().lower()
    role_slug = str(role.get("slug", "")).strip().lower()
    return role_name in expected_roles or role_slug in expected_roles


def device_status_matches(device: Dict[str, Any], expected_statuses: Optional[set[str]]) -> bool:
    if not expected_statuses:
        return True
    status = device.get("status") or {}
    status_value = str(status.get("value", "")).strip().lower()
    return status_value in expected_statuses


async def snmp_bulk_walk(
    host: str,
    port: int,
    timeout: int,
    retries: int,
    usm_user: UsmUserData,
    oid: str,
) -> List[Tuple[str, str]]:
    engine = SnmpEngine()
    transport = await UdpTransportTarget.create((host, port), timeout=timeout, retries=retries)
    normalized_oid = normalize_oid_str(oid)
    results: List[Tuple[str, str]] = []

    try:
        async for error_indication, error_status, error_index, var_binds in walk_cmd(
            engine,
            usm_user,
            transport,
            ContextData(),
            ObjectType(ObjectIdentity(normalized_oid)),
            lookupMib=False,
            lexicographicMode=False,
        ):
            if error_indication:
                raise SyncError(f"SNMP walk {normalized_oid} on {host}:{port} failed: {error_indication}")

            if error_status:
                offending = "?"
                if error_index and var_binds and int(error_index) - 1 < len(var_binds):
                    offending = var_binds[int(error_index) - 1][0].prettyPrint()
                raise SyncError(
                    f"SNMP walk {normalized_oid} on {host}:{port} failed: {error_status.prettyPrint()} at {offending}"
                )

            for var_bind in var_binds:
                object_name, object_value = var_bind
                oid_str = normalize_oid_str(object_name.prettyPrint())
                results.append((oid_str, object_value.prettyPrint()))
    finally:
        engine.close_dispatcher()

    return results


async def fetch_cdp_neighbors(
    host: str,
    port: int,
    timeout: int,
    retries: int,
    usm_user: UsmUserData,
) -> List[NeighborRecord]:
    if_name_rows, if_descr_rows, cdp_if_name_rows, device_id_rows, device_port_rows = await asyncio.gather(
        snmp_bulk_walk(host, port, timeout, retries, usm_user, IF_NAME_OID),
        snmp_bulk_walk(host, port, timeout, retries, usm_user, IF_DESCR_OID),
        snmp_bulk_walk(host, port, timeout, retries, usm_user, CDP_INTERFACE_NAME_OID),
        snmp_bulk_walk(host, port, timeout, retries, usm_user, CDP_CACHE_DEVICE_ID_OID),
        snmp_bulk_walk(host, port, timeout, retries, usm_user, CDP_CACHE_DEVICE_PORT_OID),
    )

    if_name_map = oid_suffix_map(IF_NAME_OID, if_name_rows)
    if_descr_map = oid_suffix_map(IF_DESCR_OID, if_descr_rows)
    cdp_if_name_map = oid_suffix_map(CDP_INTERFACE_NAME_OID, cdp_if_name_rows)

    local_ifindex_to_name: Dict[int, str] = {}
    all_if_indexes = set(if_name_map) | set(if_descr_map) | set(cdp_if_name_map)
    for ifindex in all_if_indexes:
        local_ifindex_to_name[ifindex] = (
            cdp_if_name_map.get(ifindex)
            or if_descr_map.get(ifindex)
            or if_name_map.get(ifindex)
            or ""
        )

    cdp_device_ids = cdp_table_map(CDP_CACHE_DEVICE_ID_OID, device_id_rows)
    cdp_ports = cdp_table_map(CDP_CACHE_DEVICE_PORT_OID, device_port_rows)

    neighbors: List[NeighborRecord] = []
    dropped_no_local = 0
    dropped_no_remote = 0

    for key, remote_device_id in cdp_device_ids.items():
        local_ifindex, _remote_index = key
        remote_port_name = cdp_ports.get(key, "")
        local_name = local_ifindex_to_name.get(local_ifindex, "")

        if not local_name:
            dropped_no_local += 1
            continue

        if not remote_device_id or not remote_port_name:
            dropped_no_remote += 1
            continue

        neighbors.append(
            NeighborRecord(
                local_ifindex=local_ifindex,
                local_interface_name=local_name,
                remote_device_id=remote_device_id,
                remote_port_name=remote_port_name,
            )
        )

    LOG.info(
        "SNMP rows on %s: ifName=%s ifDescr=%s cdpIfName=%s cdpDevId=%s cdpDevPort=%s usable=%s dropped_no_local=%s dropped_no_remote=%s",
        host,
        len(if_name_rows),
        len(if_descr_rows),
        len(cdp_if_name_rows),
        len(device_id_rows),
        len(device_port_rows),
        len(neighbors),
        dropped_no_local,
        dropped_no_remote,
    )

    if not neighbors and (device_id_rows or device_port_rows):
        LOG.warning(
            "CDP rows were read on %s but no usable neighbor records were built: ifName=%s ifDescr=%s cdpIfName=%s cdpDevId=%s cdpDevPort=%s dropped_no_local=%s dropped_no_remote=%s",
            host,
            len(if_name_rows),
            len(if_descr_rows),
            len(cdp_if_name_rows),
            len(device_id_rows),
            len(device_port_rows),
            dropped_no_local,
            dropped_no_remote,
        )

    return neighbors


def oid_suffix_map(base_oid: str, rows: List[Tuple[str, str]]) -> Dict[int, str]:
    normalized_base = normalize_oid_str(base_oid)
    prefix = f"{normalized_base}."
    result: Dict[int, str] = {}
    for oid, value in rows:
        normalized_oid = normalize_oid_str(oid)
        if not normalized_oid.startswith(prefix):
            continue
        suffix = normalized_oid[len(prefix) :]
        try:
            index = int(suffix)
        except ValueError:
            continue
        result[index] = value
    return result


def cdp_table_map(base_oid: str, rows: List[Tuple[str, str]]) -> Dict[Tuple[int, int], str]:
    normalized_base = normalize_oid_str(base_oid)
    prefix = f"{normalized_base}."
    result: Dict[Tuple[int, int], str] = {}
    for oid, value in rows:
        normalized_oid = normalize_oid_str(oid)
        if not normalized_oid.startswith(prefix):
            continue
        suffix = normalized_oid[len(prefix) :]
        parts = suffix.split(".")
        if len(parts) != 2:
            continue
        try:
            local_ifindex = int(parts[0])
            remote_index = int(parts[1])
        except ValueError:
            continue
        result[(local_ifindex, remote_index)] = value.strip()
    return result


def record_cable_delete_plan(cable_id: int, deleted_cable_ids: set[int], counters: Dict[str, int]) -> bool:
    if cable_id in deleted_cable_ids:
        return False
    deleted_cable_ids.add(cable_id)
    counters["would_delete"] += 1
    return True


def delete_existing_cable(
    netbox: NetBoxClient,
    cable_id: int,
    deleted_cable_ids: set[int],
    counters: Dict[str, int],
) -> bool:
    if cable_id in deleted_cable_ids:
        return False

    deleted = netbox.delete_cable(cable_id)
    deleted_cable_ids.add(cable_id)
    if deleted:
        counters["cables_deleted"] += 1
    return deleted


async def reconcile_cable(
    target: CableTarget,
    local_iface: Dict[str, Any],
    remote_iface: Dict[str, Any],
    netbox: NetBoxClient,
    operation_lock: asyncio.Lock,
    cable_cfg: Dict[str, Any],
    dry_run: bool,
    counters: Dict[str, int],
    deleted_cable_ids: set[int],
) -> None:
    cable_label = str(cable_cfg.get("label", "auto-cdp") or "")
    status = cable_cfg.get("status", "connected")
    overwrite_existing = config_bool(cable_cfg, "overwrite_existing", True)

    async with operation_lock:
        local_cable_id = get_interface_cable_id(local_iface)
        remote_cable_id = get_interface_cable_id(remote_iface)
        local_has_unknown_cable = interface_has_cable(local_iface) and local_cable_id is None
        remote_has_unknown_cable = interface_has_cable(remote_iface) and remote_cable_id is None

        if local_has_unknown_cable or remote_has_unknown_cable:
            LOG.error(
                "Cannot reconcile %s %s <-> %s %s: existing cable id is missing in NetBox interface payload",
                target.local_device_name,
                target.local_interface_name,
                target.remote_device_name,
                target.remote_interface_name,
            )
            counters["cable_id_missing"] += 1
            return

        if local_cable_id and remote_cable_id and local_cable_id == remote_cable_id:
            if not overwrite_existing:
                counters["already_cabled"] += 1
                return

            if dry_run:
                LOG.info(
                    "[DRY-RUN] Would refresh existing cable %s: %s %s <-> %s %s",
                    local_cable_id,
                    target.local_device_name,
                    target.local_interface_name,
                    target.remote_device_name,
                    target.remote_interface_name,
                )
                counters["would_update"] += 1
                return

            try:
                cable = netbox.update_cable(local_cable_id, status=status, label=cable_label)
                netbox.mark_interfaces_cabled(
                    target.local_interface_id,
                    target.remote_interface_id,
                    cable,
                    cable_label,
                )
                counters["cables_updated"] += 1
                LOG.info(
                    "Refreshed cable %s: %s %s <-> %s %s",
                    local_cable_id,
                    target.local_device_name,
                    target.local_interface_name,
                    target.remote_device_name,
                    target.remote_interface_name,
                )
            except Exception as exc:
                LOG.error(
                    "Failed to refresh cable %s for %s %s <-> %s %s: %s",
                    local_cable_id,
                    target.local_device_name,
                    target.local_interface_name,
                    target.remote_device_name,
                    target.remote_interface_name,
                    exc,
                )
                counters["update_errors"] += 1
            return

        existing_cable_ids = sorted({item for item in (local_cable_id, remote_cable_id) if item is not None})
        if existing_cable_ids and not overwrite_existing:
            LOG.info(
                "Skipping %s %s <-> %s %s: an interface already has a cable and overwrite_existing is disabled",
                target.local_device_name,
                target.local_interface_name,
                target.remote_device_name,
                target.remote_interface_name,
            )
            counters["already_cabled"] += 1
            return

        if dry_run:
            for cable_id in existing_cable_ids:
                if record_cable_delete_plan(cable_id, deleted_cable_ids, counters):
                    LOG.info(
                        "[DRY-RUN] Would delete existing cable %s before rewiring %s %s <-> %s %s",
                        cable_id,
                        target.local_device_name,
                        target.local_interface_name,
                        target.remote_device_name,
                        target.remote_interface_name,
                    )

            LOG.info(
                "[DRY-RUN] Would create cable: %s %s <-> %s %s",
                target.local_device_name,
                target.local_interface_name,
                target.remote_device_name,
                target.remote_interface_name,
            )
            counters["would_create"] += 1
            return

        for cable_id in existing_cable_ids:
            try:
                deleted = delete_existing_cable(netbox, cable_id, deleted_cable_ids, counters)
                if deleted:
                    LOG.info(
                        "Deleted existing cable %s before rewiring %s %s <-> %s %s",
                        cable_id,
                        target.local_device_name,
                        target.local_interface_name,
                        target.remote_device_name,
                        target.remote_interface_name,
                    )
            except Exception as exc:
                LOG.error(
                    "Failed to delete existing cable %s before rewiring %s %s <-> %s %s: %s",
                    cable_id,
                    target.local_device_name,
                    target.local_interface_name,
                    target.remote_device_name,
                    target.remote_interface_name,
                    exc,
                )
                counters["delete_errors"] += 1
                return

        try:
            cable = netbox.create_cable(
                target.local_interface_id,
                target.remote_interface_id,
                status=status,
                label=cable_label,
            )
            counters["cables_created"] += 1
            netbox.mark_interfaces_cabled(
                target.local_interface_id,
                target.remote_interface_id,
                cable,
                cable_label,
            )
            LOG.info(
                "Created cable: %s %s <-> %s %s",
                target.local_device_name,
                target.local_interface_name,
                target.remote_device_name,
                target.remote_interface_name,
            )
        except Exception as exc:
            LOG.error(
                "Failed to create cable %s %s <-> %s %s: %s",
                target.local_device_name,
                target.local_interface_name,
                target.remote_device_name,
                target.remote_interface_name,
                exc,
            )
            counters["create_errors"] += 1


def remove_stale_managed_cables(
    netbox: NetBoxClient,
    scanned_device_ids: set[int],
    desired_pairs: set[Tuple[int, int]],
    cable_cfg: Dict[str, Any],
    dry_run: bool,
    counters: Dict[str, int],
    deleted_cable_ids: set[int],
) -> None:
    if not config_bool(cable_cfg, "remove_stale", True):
        return

    cable_label = str(cable_cfg.get("label", "auto-cdp") or "")
    inspected_cable_ids: set[int] = set()

    for device_id in sorted(scanned_device_ids):
        interfaces = netbox.get_device_interfaces(device_id)
        for interface_obj in interfaces.values():
            cable_id = get_interface_cable_id(interface_obj)
            if cable_id is None or cable_id in inspected_cable_ids or cable_id in deleted_cable_ids:
                continue
            inspected_cable_ids.add(cable_id)

            try:
                cable_ref = interface_obj.get("cable")
                if not cable_has_label(netbox, cable_id, cable_ref, cable_label):
                    continue

                cable = netbox.get_cable(cable_id)
                existing_pair = get_cable_interface_ids(cable)
                if existing_pair is None:
                    LOG.warning("Could not resolve interface pair for managed cable %s; leaving it unchanged", cable_id)
                    counters["stale_cable_unknown"] += 1
                    continue

                if existing_pair in desired_pairs:
                    continue

                if dry_run:
                    if record_cable_delete_plan(cable_id, deleted_cable_ids, counters):
                        LOG.info("[DRY-RUN] Would delete stale managed cable %s", cable_id)
                    continue

                deleted = delete_existing_cable(netbox, cable_id, deleted_cable_ids, counters)
                if deleted:
                    counters["stale_cables_deleted"] += 1
                    LOG.info("Deleted stale managed cable %s", cable_id)
            except Exception as exc:
                LOG.error("Failed to inspect or delete stale managed cable %s: %s", cable_id, exc)
                counters["stale_delete_errors"] += 1


async def process_device(
    device: Dict[str, Any],
    netbox: NetBoxClient,
    resolver: DeviceResolver,
    pair_registry: PairRegistry,
    operation_lock: asyncio.Lock,
    successful_scan_device_ids: set[int],
    deleted_cable_ids: set[int],
    config: Dict[str, Any],
    usm_user: UsmUserData,
    dry_run: bool,
    counters: Dict[str, int],
) -> None:
    scan_cfg = config.get("scan", {})
    cable_cfg = config.get("cable", {})

    hostname = device.get("name", "<unknown>")
    device_ip = parse_primary_ip(device)
    if not device_ip:
        LOG.warning("Skipping %s: no primary IP in NetBox", hostname)
        counters["skipped_no_primary_ip"] += 1
        return

    LOG.info("Scanning %s (%s)", hostname, device_ip)
    try:
        neighbors = await fetch_cdp_neighbors(
            host=device_ip,
            port=int(scan_cfg.get("snmp_port", 161)),
            timeout=int(scan_cfg.get("snmp_timeout", 3)),
            retries=int(scan_cfg.get("snmp_retries", 1)),
            usm_user=usm_user,
        )
    except Exception as exc:
        LOG.error("SNMP query failed for %s (%s): %s", hostname, device_ip, exc)
        counters["snmp_errors"] += 1
        return

    successful_scan_device_ids.add(int(device["id"]))

    if not neighbors:
        LOG.info("No CDP neighbors found on %s", hostname)
        counters["devices_without_neighbors"] += 1
        return

    local_interfaces = netbox.get_device_interfaces(int(device["id"]))

    for neighbor in neighbors:
        counters["neighbors_seen"] += 1

        local_iface_key = canonical_interface_name(neighbor.local_interface_name)
        local_iface = local_interfaces.get(local_iface_key)
        if not local_iface:
            LOG.warning(
                "Device %s: local interface %s from SNMP not found in NetBox",
                hostname,
                neighbor.local_interface_name,
            )
            counters["local_interface_not_found"] += 1
            continue

        remote_device, reason = resolver.resolve(neighbor.remote_device_id)
        if not remote_device:
            LOG.info(
                "Device %s / %s -> neighbor %s on %s: %s",
                hostname,
                neighbor.local_interface_name,
                neighbor.remote_device_id,
                neighbor.remote_port_name,
                reason,
            )
            counters["neighbor_not_found"] += 1
            continue

        remote_interfaces = netbox.get_device_interfaces(int(remote_device["id"]))
        remote_iface_key = canonical_interface_name(neighbor.remote_port_name)
        remote_iface = remote_interfaces.get(remote_iface_key)
        if not remote_iface:
            LOG.warning(
                "Neighbor %s found in NetBox, but interface %s was not found (source %s %s)",
                remote_device.get("name"),
                neighbor.remote_port_name,
                hostname,
                neighbor.local_interface_name,
            )
            counters["remote_interface_not_found"] += 1
            continue

        local_iface_id = int(local_iface["id"])
        remote_iface_id = int(remote_iface["id"])

        if local_iface_id == remote_iface_id:
            LOG.warning(
                "Skipping self-link candidate on %s %s",
                hostname,
                neighbor.local_interface_name,
            )
            counters["self_links_skipped"] += 1
            continue

        reservation = await pair_registry.reserve(local_iface_id, remote_iface_id)
        if reservation == "pair_seen":
            counters["pair_already_seen"] += 1
            continue
        if reservation == "interface_seen":
            LOG.warning(
                "Skipping %s %s <-> %s %s: one interface is already reserved for another CDP link in this cycle",
                hostname,
                local_iface.get("name"),
                remote_device.get("name"),
                remote_iface.get("name"),
            )
            counters["interface_already_seen"] += 1
            continue

        target = CableTarget(
            local_device_name=str(hostname),
            local_interface_id=local_iface_id,
            local_interface_name=str(local_iface.get("name") or neighbor.local_interface_name),
            remote_device_name=str(remote_device.get("name") or neighbor.remote_device_id),
            remote_interface_id=remote_iface_id,
            remote_interface_name=str(remote_iface.get("name") or neighbor.remote_port_name),
        )
        await reconcile_cable(
            target=target,
            local_iface=local_iface,
            remote_iface=remote_iface,
            netbox=netbox,
            operation_lock=operation_lock,
            cable_cfg=cable_cfg,
            dry_run=dry_run,
            counters=counters,
            deleted_cable_ids=deleted_cable_ids,
        )


async def run(config: Dict[str, Any], dry_run: bool) -> int:
    netbox_url = get_required_env("NETBOX_URL")
    netbox_token = get_required_env("NETBOX_TOKEN")
    verify_ssl = env_bool("NETBOX_VERIFY_SSL", True)
    netbox_timeout = int(os.getenv("NETBOX_TIMEOUT", "30"))

    snmp_settings = build_snmp_settings()
    usm_user = build_usm_user_data(snmp_settings)

    netbox = NetBoxClient(
        base_url=netbox_url,
        token=netbox_token,
        verify_ssl=verify_ssl,
        timeout=netbox_timeout,
    )

    all_devices = netbox.get_all_devices()
    resolver = DeviceResolver(all_devices)

    scan_cfg = config.get("scan", {})
    role_names = {str(item).strip().lower() for item in scan_cfg.get("device_roles", []) if str(item).strip()}
    if not role_names:
        raise SyncError("config scan.device_roles must contain at least one role name or slug")

    status_values = {
        str(item).strip().lower() for item in scan_cfg.get("device_statuses", []) if str(item).strip()
    }
    expected_statuses = status_values or None

    targets = [
        device
        for device in all_devices
        if device_role_matches(device, role_names) and device_status_matches(device, expected_statuses)
    ]
    if not targets:
        LOG.warning("No devices matched roles=%s statuses=%s", sorted(role_names), sorted(status_values))
        return 0

    max_concurrency = int(scan_cfg.get("max_concurrency", 10))
    semaphore = asyncio.Semaphore(max_concurrency)
    pair_registry = PairRegistry()
    operation_lock = asyncio.Lock()
    successful_scan_device_ids: set[int] = set()
    deleted_cable_ids: set[int] = set()

    counters = {
        "neighbors_seen": 0,
        "cables_created": 0,
        "cables_updated": 0,
        "cables_deleted": 0,
        "stale_cables_deleted": 0,
        "would_create": 0,
        "would_update": 0,
        "would_delete": 0,
        "already_cabled": 0,
        "pair_already_seen": 0,
        "interface_already_seen": 0,
        "neighbor_not_found": 0,
        "local_interface_not_found": 0,
        "remote_interface_not_found": 0,
        "devices_without_neighbors": 0,
        "skipped_no_primary_ip": 0,
        "self_links_skipped": 0,
        "cable_id_missing": 0,
        "stale_cable_unknown": 0,
        "create_errors": 0,
        "update_errors": 0,
        "delete_errors": 0,
        "stale_delete_errors": 0,
        "snmp_errors": 0,
    }

    LOG.info("Loaded %s devices from NetBox, %s matched for scanning", len(all_devices), len(targets))

    async def guarded(device: Dict[str, Any]) -> None:
        async with semaphore:
            await process_device(
                device=device,
                netbox=netbox,
                resolver=resolver,
                pair_registry=pair_registry,
                operation_lock=operation_lock,
                successful_scan_device_ids=successful_scan_device_ids,
                deleted_cable_ids=deleted_cable_ids,
                config=config,
                usm_user=usm_user,
                dry_run=dry_run,
                counters=counters,
            )

    await asyncio.gather(*(guarded(device) for device in targets))

    remove_stale_managed_cables(
        netbox=netbox,
        scanned_device_ids=successful_scan_device_ids,
        desired_pairs=pair_registry.pairs(),
        cable_cfg=config.get("cable", {}),
        dry_run=dry_run,
        counters=counters,
        deleted_cable_ids=deleted_cable_ids,
    )

    LOG.info("Summary: %s", ", ".join(f"{key}={value}" for key, value in sorted(counters.items())))
    has_errors = any(
        counters[key] > 0
        for key in (
            "create_errors",
            "update_errors",
            "delete_errors",
            "stale_delete_errors",
            "snmp_errors",
            "cable_id_missing",
        )
    )
    return 0 if not has_errors else 1


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Discover CDP neighbors via SNMPv3 and sync NetBox cables")
    parser.add_argument("--config", default=os.getenv("CONFIG_FILE", "/app/config.yaml"), help="Path to YAML config")
    parser.add_argument("--dry-run", action="store_true", help="Do not create cables, only log actions")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    setup_logging(os.getenv("LOG_LEVEL", "INFO"))

    try:
        config = load_config(args.config)
        interval_hours = get_schedule_interval_hours(config)

        if interval_hours is None:
            return asyncio.run(run(config=config, dry_run=args.dry_run))

        exit_code = 0
        cycle = 0
        LOG.info("Schedule enabled: sync will run every %s hours", interval_hours)

        while True:
            cycle += 1
            try:
                config = load_config(args.config)
                interval_hours = get_schedule_interval_hours(config)
                LOG.info("Starting sync cycle #%s", cycle)
                exit_code = asyncio.run(run(config=config, dry_run=args.dry_run))
                if exit_code == 0:
                    LOG.info("Sync cycle #%s completed successfully", cycle)
                else:
                    LOG.warning("Sync cycle #%s completed with exit code %s", cycle, exit_code)
            except KeyboardInterrupt:
                raise
            except Exception as exc:
                exit_code = 1
                LOG.exception("Sync cycle #%s failed: %s", cycle, exc)

            if interval_hours is None:
                LOG.info("Schedule interval is now disabled in config; stopping after cycle #%s", cycle)
                return exit_code

            LOG.info("Sleeping %.2f hours before the next sync cycle", interval_hours)
            time.sleep(interval_hours * 3600)
    except KeyboardInterrupt:
        LOG.warning("Interrupted by user")
        return 130
    except Exception as exc:
        LOG.exception("Fatal error: %s", exc)
        return 1


if __name__ == "__main__":
    sys.exit(main())
