"""Settings for the bank service.

Everything secret comes from environment variables. The service refuses to start
if a key is missing or too short, instead of falling back to a default.
Generate a fresh set with:  python -m bank.keys > .env
"""

import json
import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

from .client import LOCAL_HOSTS
from .security import DEFAULT_KEY_ID

MIN_KEY_BYTES = 32
KEY_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,32}$")

SCOPES = {
    "authorize:in_store",  # card terminals
    "authorize:online",  # online checkouts
    "approvals:decide",  # the cardholder's own device
    "fraud:score",  # fraud tools (e.g. the MCP server)
    "alerts:read",
    "stats:read",
}


class ConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class Client:
    id: str
    keys: dict[str, bytes] = field(repr=False)  # key id -> secret; several while rotating
    scopes: frozenset[str]
    webhook_url: str = ""  # where payment results go; empty means no webhooks
    webhook_secret: bytes = field(default=b"", repr=False)
    webhook_key_id: str = DEFAULT_KEY_ID  # sent with each webhook so merchants can rotate


@dataclass(frozen=True)
class Settings:
    env: str
    card_pan: str
    card_otp_secret: str  # base32 TOTP secret shared with the card
    card_key: bytes  # signs in-store cryptograms on the card
    device_key: bytes  # signs purchase approvals on the cardholder's device
    token_key: bytes  # tokenizes card numbers in logs
    clients: dict[str, Client]
    cvv_step_seconds: int = 120
    max_clock_skew_seconds: int = 300
    requests_per_minute: int = 60
    max_body_bytes: int = 16_384
    audit_log_path: str = "audit.log"
    ledger_path: str = ":memory:"

    def __repr__(self) -> str:  # never print keys by accident
        return f"Settings(env={self.env!r}, clients={sorted(self.clients)})"


def _secret(name: str) -> bytes:
    value = os.environ.get(name, "")
    if len(value.encode()) < MIN_KEY_BYTES:
        raise ConfigError(f"{name} must be set to at least {MIN_KEY_BYTES} bytes")
    return value.encode()


def _check_webhook(client_id: str, url: str, secret: bytes, key_id: str) -> None:
    if not KEY_ID_PATTERN.match(key_id):
        raise ConfigError(f"client {client_id!r} has an invalid webhook_key_id {key_id!r}")
    if len(secret) < MIN_KEY_BYTES:
        raise ConfigError(f"client {client_id!r} needs a webhook_secret of {MIN_KEY_BYTES}+ bytes")
    parsed = urlparse(url)
    # payment results only travel over TLS, unless the merchant is on this machine
    if parsed.scheme != "https" and parsed.hostname not in LOCAL_HOSTS:
        raise ConfigError(f"client {client_id!r} webhook_url must use https")


def _keys(client_id: str, entry: dict) -> dict[str, bytes]:
    keys = {str(key_id): str(secret).encode() for key_id, secret in entry.get("keys", {}).items()}
    if "secret" in entry:
        keys.setdefault(DEFAULT_KEY_ID, str(entry["secret"]).encode())
    if not keys:
        raise ConfigError(f"client {client_id!r} needs a secret or keys")
    for key_id, secret in keys.items():
        if not KEY_ID_PATTERN.match(key_id):
            raise ConfigError(f"client {client_id!r} has an invalid key id {key_id!r}")
        if len(secret) < MIN_KEY_BYTES:
            raise ConfigError(f"client {client_id!r} key {key_id!r} needs {MIN_KEY_BYTES}+ bytes")
    return keys


def _clients(raw: str) -> dict[str, Client]:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError("BANK_CLIENTS is not valid JSON") from exc
    clients = {}
    for client_id, entry in data.items():
        keys = _keys(client_id, entry)
        scopes = frozenset(entry.get("scopes", []))
        unknown = scopes - SCOPES
        if unknown:
            raise ConfigError(f"client {client_id!r} has unknown scopes {sorted(unknown)}")
        webhook_url = str(entry.get("webhook_url", ""))
        webhook_secret = str(entry.get("webhook_secret", "")).encode()
        webhook_key_id = str(entry.get("webhook_key_id", DEFAULT_KEY_ID))
        if webhook_url:
            _check_webhook(client_id, webhook_url, webhook_secret, webhook_key_id)
        clients[client_id] = Client(
            client_id, keys, scopes, webhook_url, webhook_secret, webhook_key_id
        )
    if not clients:
        raise ConfigError("BANK_CLIENTS has no clients")
    return clients


def load_settings() -> Settings:
    otp_secret = os.environ.get("BANK_CARD_OTP_SECRET", "")
    if len(otp_secret) < 32:
        raise ConfigError("BANK_CARD_OTP_SECRET must be a base32 secret of 32+ characters")
    return Settings(
        env=os.environ.get("BANK_ENV", "production"),
        card_pan=os.environ.get("BANK_CARD_PAN", "4111111111111111"),
        card_otp_secret=otp_secret,
        card_key=_secret("BANK_CARD_KEY"),
        device_key=_secret("BANK_DEVICE_KEY"),
        token_key=_secret("BANK_TOKEN_KEY"),
        clients=_clients(os.environ.get("BANK_CLIENTS", "")),
        audit_log_path=os.environ.get("BANK_AUDIT_LOG", "audit.log"),
        ledger_path=os.environ.get("BANK_LEDGER_DB", "ledger.db"),
    )
