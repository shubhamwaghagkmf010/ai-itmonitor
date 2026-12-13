"""Settings an administrator can change at run time, kept in the database.

Every setting is declared here with its type, bounds and default, so a value that is saved is always
one the rest of the code can use. Reading a setting that was never saved returns the default."""
import ipaddress
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from backend.app.core.config import settings as env_settings
from backend.app.models.entities import SystemSetting

# key -> spec. `group` places it in the console; `default` may be a callable for env-derived defaults.
SPECS: Dict[str, dict] = {
    # --- sign-in security ---
    "password_min_length":  {"group": "security", "type": "int", "min": 10, "max": 64, "default": 10,
                             "label": "Minimum password length"},
    "password_expiry_days": {"group": "security", "type": "int", "min": 0, "max": 730, "default": 0,
                             "label": "Password expires after (days, 0 = never)"},
    "password_history":     {"group": "security", "type": "int", "min": 0, "max": 24, "default": 5,
                             "label": "Remember last N passwords (0 = off)"},
    "max_failed_logins":    {"group": "security", "type": "int", "min": 3, "max": 20, "default": 5,
                             "label": "Failed logins before the account locks"},
    "lockout_minutes":      {"group": "security", "type": "int", "min": 1, "max": 1440, "default": 15,
                             "label": "Lockout length (minutes)"},
    "session_idle_minutes": {"group": "security", "type": "int", "min": 0, "max": 1440, "default": 0,
                             "label": "Sign out after idle minutes (0 = off)"},
    "admin_ip_allowlist":   {"group": "security", "type": "iplist", "default": [],
                             "label": "Admin console only from these IPs/networks (empty = anywhere)"},
    "require_2fa_admin":    {"group": "security", "type": "bool", "default": False,
                             "label": "Require two-factor sign-in for administrators"},
    "confirm_dangerous":    {"group": "security", "type": "bool", "default": True,
                             "label": "Ask for your password and a reason before removing a machine or killing a process"},
    # --- system ---
    "retention_days":       {"group": "system", "type": "int", "min": 1, "max": 3650,
                             "default": lambda: env_settings.METRIC_RETENTION_DAYS,
                             "label": "Keep telemetry for (days)"},
    "agent_auto_update":    {"group": "system", "type": "bool", "default": True,
                             "label": "Let agents update themselves"},
    "agent_min_version":    {"group": "system", "type": "version", "default": "",
                             "label": "Flag agents older than this version (blank = off)"},
    "wake_cooldown_seconds": {"group": "system", "type": "int", "min": 0, "max": 3600, "default": 0,
                              "label": "Wait this many seconds between wake requests for one machine (minimum 4)"},
    "ai_enabled":           {"group": "system", "type": "bool", "default": True,
                             "label": "AI assistant enabled"},
}


def _default(spec: dict):
    d = spec["default"]
    return d() if callable(d) else d


def validate(key: str, value: Any) -> Any:
    """Returns the cleaned value or raises ValueError with a message fit to show the administrator."""
    spec = SPECS.get(key)
    if spec is None:
        raise ValueError(f"Unknown setting '{key[:40]}'")
    t = spec["type"]
    if t == "bool":
        if not isinstance(value, bool):
            raise ValueError(f"{spec['label']}: must be true or false")
        return value
    if t == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{spec['label']}: must be a whole number")
        if value < spec["min"] or value > spec["max"]:
            raise ValueError(f"{spec['label']}: must be between {spec['min']} and {spec['max']}")
        return value
    if t == "version":
        if not isinstance(value, str):
            raise ValueError(f"{spec['label']}: must be text")
        value = value.strip()
        if value and not _is_version(value):
            raise ValueError(f"{spec['label']}: use the form 1.2.3")
        return value
    if t == "iplist":
        if not isinstance(value, list) or len(value) > 50:
            raise ValueError(f"{spec['label']}: must be a list of at most 50 entries")
        cleaned = []
        for item in value:
            try:
                cleaned.append(str(ipaddress.ip_network(str(item).strip(), strict=False)))
            except ValueError:
                raise ValueError(f"'{str(item)[:40]}' is not an IP address or network")
        return cleaned
    raise ValueError("Unsupported setting type")


def _is_version(v: str) -> bool:
    parts = v.split(".")
    return len(parts) == 3 and all(p.isdigit() and len(p) <= 6 for p in parts)


def get_setting(db: Session, key: str) -> Any:
    spec = SPECS[key]
    row = db.get(SystemSetting, key)
    if row is None or row.value is None:
        return _default(spec)
    try:
        return validate(key, row.value)
    except ValueError:
        return _default(spec)  # a hand-edited bad value must never break sign-in


def get_all(db: Session) -> Dict[str, Any]:
    stored = {r.key: r for r in db.query(SystemSetting).all()}
    out = {}
    for key, spec in SPECS.items():
        row = stored.get(key)
        out[key] = get_setting(db, key) if row else _default(spec)
    return out


def set_setting(db: Session, key: str, value: Any, actor: Optional[str]) -> Any:
    value = validate(key, value)
    row = db.get(SystemSetting, key)
    if row is None:
        row = SystemSetting(key=key, value=value, updated_by=actor)
        db.add(row)
    else:
        row.value = value
        row.updated_by = actor
    db.commit()
    return value


def describe() -> list:
    return [{"key": k, "group": v["group"], "type": v["type"], "label": v["label"],
             "min": v.get("min"), "max": v.get("max"), "default": _default(v)} for k, v in SPECS.items()]


def ip_allowed(allow: list, ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(n, strict=False) for n in allow)


def version_tuple(v) -> Optional[tuple]:
    """(1, 2, 3) for a plain x.y.z version; None for anything else (including suffixed legacy versions)."""
    if not isinstance(v, str) or not _is_version(v.strip()):
        return None
    return tuple(int(p) for p in v.strip().split("."))


def is_outdated(version, minimum: str) -> bool:
    """True when `version` is below `minimum`. A version that cannot be read counts as outdated."""
    if not minimum:
        return False
    need = version_tuple(minimum)
    have = version_tuple(version)
    return need is not None and (have is None or have < need)
