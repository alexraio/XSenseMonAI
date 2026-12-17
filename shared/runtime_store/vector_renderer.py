"""Atomic runtime Vector YAML renderer for `--watch-config` hot-reloading."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

_ENV_CALL_RE = re.compile(
    r'^(?P<indent>[ \t]*)(?P<val_var>[A-Za-z_][A-Za-z0-9_]*)\s*,\s*(?P<err_var>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*get_env_var\("(?P<env_name>[A-Z0-9_]+)"\)\s*$',
    re.MULTILINE,
)


def _format_setting_for_env(env_name: str, settings: Mapping[str, Any]) -> str:
    if env_name == "WHITELIST_OUTBOUND_PORTS":
        return str(
            settings.get("whitelist_outbound_ports")
            or "53,80,123,443,465,587,853,993,51820,1194"
        )
    if env_name == "PFSENSE_WAN_INTERFACES":
        return str(
            settings.get("pfsense_wan_interfaces")
            or "wan,igb0,em0,vtnet0,pppoe0,ix0,re0,igc0"
        )
    if env_name == "ENDPOINT_INGEST_TOKEN":
        return str(settings.get("endpoint_ingest_token") or "")
    if env_name == "ENDPOINT_ALLOW_UNAUTHENTICATED":
        return "true" if bool(settings.get("endpoint_allow_unauthenticated", False)) else "false"
    if env_name == "FRITZBOX_INGEST_TOKEN":
        return str(settings.get("fritzbox_ingest_token") or "")
    if env_name == "FRITZBOX_ALLOW_UNAUTHENTICATED":
        return "true" if bool(settings.get("fritzbox_allow_unauthenticated", False)) else "false"
    return ""


def render_vector_runtime_yaml(template_text: str, settings: Mapping[str, Any]) -> str:
    """Substitute dynamic `get_env_var(...)` bindings in vector.yaml with static VRL literals."""

    def _replace(match: re.Match[str]) -> str:
        indent = match.group("indent")
        val_var = match.group("val_var")
        err_var = match.group("err_var")
        env_name = match.group("env_name")
        literal = json.dumps(_format_setting_for_env(env_name, settings))
        return f"{indent}{val_var} = {literal}\n{indent}{err_var} = null"

    return _ENV_CALL_RE.sub(_replace, template_text)


def render_vector_runtime_config(
    template_path: Path,
    output_path: Path,
    settings: Mapping[str, Any],
) -> Path:
    """Atomically write a hot-reloadable Vector YAML configuration file."""
    template_text = template_path.read_text(encoding="utf-8")
    rendered = render_vector_runtime_yaml(template_text, settings)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    # Hidden dotfile with .tmp suffix so Vector's --config-dir watcher ignores it before os.replace
    tmp_path = output_path.parent / f".{output_path.name}.tmp.{os.getpid()}"
    try:
        with tmp_path.open("w", encoding="utf-8") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, output_path)
    except OSError:
        tmp_path.unlink(missing_ok=True)
        raise
    return output_path
