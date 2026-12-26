"""Postman-Collection-style Server, SSH, Password & Environment Vault.

Provides:
- Named Server Environments (e.g., Production VPS, Staging Docker, Localhost)
- Structured SSH target fields (host, port, user, auth_type, password, key_path, profile)
- Arbitrary Postman-style key/value/type (default|secret)/enabled variable rows
- {{VARIABLE}} template interpolation engine
- Standard Postman Environment JSON import & export (_postman_variable_scope="environment")
- At-rest Fernet encryption for secret values (falls back safely if cryptography absent)
- Zero secret leakage in masked API outputs, logs, or redacted exports
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from enixera_sec_bot.core.rules_db import default_project_root
from enixera_sec_bot.core.session import atomic_write_json

try:
    from cryptography.fernet import Fernet, InvalidToken
except ImportError:  # pragma: no cover
    Fernet = None  # type: ignore
    InvalidToken = Exception  # type: ignore

MASK_SENTINEL = "••••••••"
VAR_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")


def default_vault_dir() -> Path:
    env_dir = os.environ.get("ENIXERA_VAULT_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    return default_project_root() / ".enixera_vault"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _SecretCipher:
    """Local Fernet symmetric cipher storing its key in .enixera_vault/.vault.key."""

    def __init__(self, vault_dir: Path) -> None:
        self.vault_dir = vault_dir
        self.key_path = vault_dir / ".vault.key"
        self._fernet = None
        if Fernet is not None:
            self.vault_dir.mkdir(parents=True, exist_ok=True)
            if self.key_path.exists():
                key = self.key_path.read_bytes().strip()
            else:
                key = Fernet.generate_key()
                self.key_path.write_bytes(key)
                try:
                    os.chmod(self.key_path, 0o600)
                except OSError:
                    pass
            self._fernet = Fernet(key)

    @property
    def mode(self) -> str:
        return "fernet-aes128" if self._fernet is not None else "base64-obfuscated"

    def encrypt(self, plaintext: str) -> str:
        if not plaintext:
            return ""
        if plaintext.startswith("enc:v1:") or plaintext.startswith("b64:v1:"):
            return plaintext
        if self._fernet is not None:
            token = self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
            return f"enc:v1:{token}"
        return "b64:v1:" + base64.b64encode(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, stored: str) -> str:
        if not stored:
            return ""
        if stored.startswith("enc:v1:") and self._fernet is not None:
            try:
                return self._fernet.decrypt(stored[7:].encode("ascii")).decode("utf-8")
            except InvalidToken:
                return ""
        if stored.startswith("b64:v1:"):
            try:
                return base64.b64decode(stored[7:].encode("ascii")).decode("utf-8")
            except Exception:
                return ""
        return stored


class EnvVault:
    """Manages Postman-style Server / SSH / Secret Environment Collections."""

    def __init__(self, vault_dir: str | Path | None = None) -> None:
        self.vault_dir = Path(vault_dir) if vault_dir else default_vault_dir()
        self.vault_file = self.vault_dir / "environments.json"
        self.cipher = _SecretCipher(self.vault_dir)
        self._ensure_initialized()

    def _ensure_initialized(self) -> None:
        if self.vault_file.exists():
            return
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        now = _utc_now()
        default_env = {
            "id": "env-localhost",
            "name": f"Localhost ({socket.gethostname()})",
            "active": True,
            "server": {
                "host": "127.0.0.1",
                "ssh_port": 22,
                "ssh_user": os.environ.get("USERNAME") or os.environ.get("USER") or "root",
                "auth_type": "key",
                "ssh_password_enc": "",
                "ssh_key_path": "~/.ssh/id_ed25519",
                "server_profile": "windows-server" if os.name == "nt" else "linux-server",
                "os_type": "windows" if os.name == "nt" else "linux",
                "notes": "Default local workstation / server profile.",
            },
            "variables": [
                {"key": "LOG_PATH", "value": "reports/live_watch.log", "type": "default", "enabled": True, "description": "Primary watched server log path"},
                {"key": "DATABASE_URL", "value": "postgresql://user:pass@localhost:5432/enixera", "type": "default", "enabled": True, "description": "Optional external DB connection URL"},
                {"key": "ALERT_MIN_SEVERITY", "value": "high", "type": "default", "enabled": True, "description": "Minimum alert severity for DB/Webhook"},
                {"key": "WEBHOOK_SECRET", "value": "", "type": "secret", "enabled": False, "description": "Optional Telegram/Webhook alert token"},
            ],
            "created_at": now,
            "updated_at": now,
        }
        atomic_write_json(
            self.vault_file,
            {
                "schema_version": "enixera_sec_bot-env-vault/v1",
                "cipher": self.cipher.mode,
                "active_env_id": "env-localhost",
                "environments": [default_env],
            },
        )

    def _load_raw(self) -> dict[str, Any]:
        return json.loads(self.vault_file.read_text(encoding="utf-8"))

    def _save_raw(self, data: dict[str, Any]) -> None:
        data["cipher"] = self.cipher.mode
        atomic_write_json(self.vault_file, data)

    def _present_env(self, raw_env: dict[str, Any], include_secrets: bool = False) -> dict[str, Any]:
        srv = dict(raw_env.get("server") or {})
        pwd_enc = str(srv.pop("ssh_password_enc", "") or "")
        has_pwd = bool(pwd_enc)
        srv["has_password"] = has_pwd
        srv["ssh_password"] = (
            self.cipher.decrypt(pwd_enc) if (include_secrets and has_pwd) else (MASK_SENTINEL if has_pwd else "")
        )

        vars_out = []
        for v in raw_env.get("variables") or []:
            vtype = "secret" if str(v.get("type", "default")).lower() == "secret" else "default"
            raw_val = str(v.get("value") or "")
            if vtype == "secret":
                has_val = bool(raw_val)
                val_out = (
                    self.cipher.decrypt(raw_val)
                    if (include_secrets and has_val)
                    else (MASK_SENTINEL if has_val else "")
                )
            else:
                has_val = bool(raw_val)
                val_out = raw_val
            vars_out.append(
                {
                    "key": str(v.get("key") or "").strip(),
                    "value": val_out,
                    "type": vtype,
                    "enabled": bool(v.get("enabled", True)),
                    "has_value": has_val,
                    "description": str(v.get("description") or ""),
                }
            )

        return {
            "id": raw_env["id"],
            "name": raw_env["name"],
            "active": bool(raw_env.get("active", False)),
            "server": srv,
            "variables": vars_out,
            "created_at": raw_env.get("created_at", ""),
            "updated_at": raw_env.get("updated_at", ""),
        }

    def list_environments(self, include_secrets: bool = False) -> dict[str, Any]:
        data = self._load_raw()
        active_id = data.get("active_env_id")
        envs = []
        for e in data.get("environments") or []:
            e_copy = dict(e)
            e_copy["active"] = e.get("id") == active_id
            envs.append(self._present_env(e_copy, include_secrets=include_secrets))
        return {
            "cipher": self.cipher.mode,
            "vault_path": str(self.vault_file),
            "active_env_id": active_id,
            "count": len(envs),
            "environments": envs,
        }

    def get_environment(self, env_id: str | None = None, include_secrets: bool = False) -> dict[str, Any]:
        data = self._load_raw()
        target_id = env_id or data.get("active_env_id")
        for e in data.get("environments") or []:
            if e.get("id") == target_id:
                e_copy = dict(e)
                e_copy["active"] = e.get("id") == data.get("active_env_id")
                return self._present_env(e_copy, include_secrets=include_secrets)
        raise KeyError(f"Environment not found: {target_id}")

    def upsert_environment(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Create or update a Server/SSH/Postman Environment securely."""
        data = self._load_raw()
        envs: list[dict[str, Any]] = data.get("environments") or []
        now = _utc_now()

        env_id = str(payload.get("id") or "").strip()
        existing = next((e for e in envs if e.get("id") == env_id), None) if env_id else None
        if not env_id:
            slug = re.sub(r"[^a-z0-9]+", "-", str(payload.get("name") or "server").lower()).strip("-")[:20] or "server"
            env_id = f"env-{slug}-{uuid.uuid4().hex[:6]}"

        name = str(payload.get("name") or (existing["name"] if existing else env_id)).strip()
        in_srv = payload.get("server") or {}
        old_srv = (existing or {}).get("server") or {}

        # Preserve encrypted password if masked sentinel was sent back unchanged
        raw_pwd = in_srv.get("ssh_password")
        if raw_pwd is None or raw_pwd == MASK_SENTINEL:
            pwd_enc = str(old_srv.get("ssh_password_enc") or "")
        elif raw_pwd == "":
            pwd_enc = ""
        else:
            pwd_enc = self.cipher.encrypt(str(raw_pwd))

        try:
            ssh_port = int(in_srv.get("ssh_port", old_srv.get("ssh_port", 22)))
        except (TypeError, ValueError):
            ssh_port = 22
        ssh_port = max(1, min(65535, ssh_port))

        auth_type = str(in_srv.get("auth_type", old_srv.get("auth_type", "key"))).lower()
        if auth_type not in ("key", "password"):
            auth_type = "key"

        server_obj = {
            "host": str(in_srv.get("host", old_srv.get("host", ""))).strip(),
            "ssh_port": ssh_port,
            "ssh_user": str(in_srv.get("ssh_user", old_srv.get("ssh_user", "root"))).strip(),
            "auth_type": auth_type,
            "ssh_password_enc": pwd_enc,
            "ssh_key_path": str(in_srv.get("ssh_key_path", old_srv.get("ssh_key_path", ""))).strip(),
            "server_profile": str(in_srv.get("server_profile", old_srv.get("server_profile", "linux-server"))).strip(),
            "os_type": str(in_srv.get("os_type", old_srv.get("os_type", "linux"))).strip().lower(),
            "notes": str(in_srv.get("notes", old_srv.get("notes", ""))).strip(),
        }

        old_vars_by_key = {
            str(v.get("key") or ""): v for v in ((existing or {}).get("variables") or [])
        }
        new_vars: list[dict[str, Any]] = []
        for v in (payload.get("variables") if "variables" in payload else (existing or {}).get("variables") or []):
            k = str(v.get("key") or "").strip()
            if not k:
                continue
            vtype = "secret" if str(v.get("type", "default")).lower() == "secret" else "default"
            val_in = v.get("value")
            if vtype == "secret":
                if val_in == MASK_SENTINEL:
                    val_store = str((old_vars_by_key.get(k) or {}).get("value") or "")
                elif not val_in:
                    val_store = ""
                else:
                    val_store = self.cipher.encrypt(str(val_in))
            else:
                val_store = str(val_in or "")
            new_vars.append(
                {
                    "key": k,
                    "value": val_store,
                    "type": vtype,
                    "enabled": bool(v.get("enabled", True)),
                    "description": str(v.get("description") or "").strip(),
                }
            )

        record = {
            "id": env_id,
            "name": name,
            "active": bool(payload.get("active", False)),
            "server": server_obj,
            "variables": new_vars,
            "created_at": existing["created_at"] if existing else now,
            "updated_at": now,
        }

        if existing:
            idx = envs.index(existing)
            envs[idx] = record
        else:
            envs.append(record)

        if payload.get("set_active") or payload.get("active") or not data.get("active_env_id"):
            data["active_env_id"] = env_id

        data["environments"] = envs
        self._save_raw(data)
        return self.get_environment(env_id, include_secrets=False)

    def set_active(self, env_id: str) -> dict[str, Any]:
        data = self._load_raw()
        if not any(e.get("id") == env_id for e in (data.get("environments") or [])):
            raise KeyError(f"Environment not found: {env_id}")
        data["active_env_id"] = env_id
        self._save_raw(data)
        return self.get_environment(env_id, include_secrets=False)

    def delete_environment(self, env_id: str) -> dict[str, Any]:
        data = self._load_raw()
        envs = data.get("environments") or []
        remaining = [e for e in envs if e.get("id") != env_id]
        if len(remaining) == len(envs):
            raise KeyError(f"Environment not found: {env_id}")
        data["environments"] = remaining
        if data.get("active_env_id") == env_id:
            data["active_env_id"] = remaining[0]["id"] if remaining else ""
        self._save_raw(data)
        return {"deleted": env_id, "active_env_id": data["active_env_id"], "remaining": len(remaining)}

    def build_variable_map(self, env_id: str | None = None, include_secrets: bool = True) -> dict[str, str]:
        """Build complete {{VAR}} dictionary combining built-in Server/SSH fields + enabled custom vars."""
        env = self.get_environment(env_id, include_secrets=include_secrets)
        srv = env["server"]
        var_map: dict[str, str] = {
            "ENV_NAME": env["name"],
            "SERVER_HOST": str(srv.get("host") or ""),
            "SSH_HOST": str(srv.get("host") or ""),
            "SSH_PORT": str(srv.get("ssh_port") or 22),
            "SSH_USER": str(srv.get("ssh_user") or ""),
            "SSH_AUTH_TYPE": str(srv.get("auth_type") or "key"),
            "SSH_PASSWORD": str(srv.get("ssh_password") or ""),
            "SSH_KEY_PATH": str(srv.get("ssh_key_path") or ""),
            "SERVER_PROFILE": str(srv.get("server_profile") or "linux-server"),
            "SERVER_OS": str(srv.get("os_type") or "linux"),
        }
        for v in env["variables"]:
            if v.get("enabled", True) and v.get("key"):
                var_map[v["key"]] = str(v.get("value") or "")
        return var_map

    def resolve_template(
        self,
        template: str,
        env_id: str | None = None,
        mask_secrets: bool = True,
    ) -> str:
        """Interpolate Postman-style {{VARIABLE}} tokens safely."""
        vmap = self.build_variable_map(env_id=env_id, include_secrets=not mask_secrets)

        def _repl(match: re.Match[str]) -> str:
            key = match.group(1)
            return vmap.get(key, match.group(0))

        return VAR_RE.sub(_repl, template)

    def export_postman_environment(
        self,
        env_id: str | None = None,
        redact_secrets: bool = True,
    ) -> dict[str, Any]:
        """Export an environment in standard Postman Environment v2 JSON schema."""
        env = self.get_environment(env_id, include_secrets=not redact_secrets)
        srv = env["server"]
        values: list[dict[str, Any]] = [
            {"key": "SERVER_HOST", "value": srv.get("host", ""), "type": "default", "enabled": True},
            {"key": "SSH_PORT", "value": str(srv.get("ssh_port", 22)), "type": "default", "enabled": True},
            {"key": "SSH_USER", "value": srv.get("ssh_user", ""), "type": "default", "enabled": True},
            {"key": "SSH_AUTH_TYPE", "value": srv.get("auth_type", "key"), "type": "default", "enabled": True},
            {
                "key": "SSH_PASSWORD",
                "value": "" if redact_secrets else srv.get("ssh_password", ""),
                "type": "secret",
                "enabled": srv.get("auth_type") == "password",
            },
            {"key": "SSH_KEY_PATH", "value": srv.get("ssh_key_path", ""), "type": "default", "enabled": srv.get("auth_type") == "key"},
            {"key": "SERVER_PROFILE", "value": srv.get("server_profile", "linux-server"), "type": "default", "enabled": True},
            {"key": "SERVER_OS", "value": srv.get("os_type", "linux"), "type": "default", "enabled": True},
        ]
        builtin_keys = {v["key"] for v in values}
        for v in env["variables"]:
            if v["key"] in builtin_keys:
                continue
            val = "" if (redact_secrets and v["type"] == "secret") else v["value"]
            values.append(
                {
                    "key": v["key"],
                    "value": val,
                    "type": v["type"],
                    "enabled": bool(v.get("enabled", True)),
                }
            )
        return {
            "id": env["id"],
            "name": env["name"],
            "values": values,
            "_postman_variable_scope": "environment",
            "_postman_exported_at": _utc_now(),
            "_postman_exported_using": "enixera-sec-bot/0.5.11",
        }

    def import_postman_environment(
        self,
        postman_doc: dict[str, Any],
        set_active: bool = True,
    ) -> dict[str, Any]:
        """Import a Postman Environment JSON (or Collection variable list) into Enixera-Sec-Bot Vault."""
        name = str(postman_doc.get("name") or (postman_doc.get("info") or {}).get("name") or "Imported Postman Env").strip()
        raw_values = postman_doc.get("values") or postman_doc.get("variable") or []
        if not isinstance(raw_values, list):
            raise ValueError("Invalid Postman JSON: expected 'values' or 'variable' array.")

        srv: dict[str, Any] = {
            "host": "",
            "ssh_port": 22,
            "ssh_user": "root",
            "auth_type": "key",
            "ssh_password": "",
            "ssh_key_path": "",
            "server_profile": "linux-server",
            "os_type": "linux",
            "notes": f"Imported from Postman JSON ({_utc_now()})",
        }
        custom_vars: list[dict[str, Any]] = []
        mapping = {
            "SERVER_HOST": "host",
            "SSH_HOST": "host",
            "HOST": "host",
            "SSH_PORT": "ssh_port",
            "SSH_USER": "ssh_user",
            "SSH_USERNAME": "ssh_user",
            "SSH_AUTH_TYPE": "auth_type",
            "SSH_PASSWORD": "ssh_password",
            "SSH_KEY_PATH": "ssh_key_path",
            "SERVER_PROFILE": "server_profile",
            "SERVER_OS": "os_type",
        }

        for row in raw_values:
            if not isinstance(row, dict):
                continue
            k = str(row.get("key") or "").strip()
            if not k:
                continue
            val = str(row.get("value") or "")
            vtype = "secret" if str(row.get("type", "default")).lower() == "secret" or any(
                tok in k.upper() for tok in ("PASS", "SECRET", "TOKEN", "API_KEY", "PRIVATE_KEY")
            ) else "default"
            enabled = bool(row.get("enabled", True))
            upper_k = k.upper()
            if upper_k in mapping:
                field = mapping[upper_k]
                if field == "ssh_port":
                    try:
                        srv["ssh_port"] = int(val)
                    except ValueError:
                        pass
                else:
                    srv[field] = val
                    if field == "ssh_password" and val:
                        srv["auth_type"] = "password"
            else:
                custom_vars.append(
                    {
                        "key": k,
                        "value": val,
                        "type": vtype,
                        "enabled": enabled,
                        "description": str(row.get("description") or ""),
                    }
                )

        return self.upsert_environment(
            {
                "name": name,
                "server": srv,
                "variables": custom_vars,
                "set_active": set_active,
            }
        )
