"""The Anchore credential envelope and run settings: validation, canonical identity, discovery (req-anchore-connection).

An envelope, scope ``anchore``, kind ``anchore_api_credential``, holds the credential and what reaching
the instance needs (the API root, a CA bundle, the scheme). A run configuration's settings name the
account and what to read (req-anchore-run-configuration). This module is the consumer-side check the
secrets spec leaves to the consumer (``req-tap-cares-secrets-validation``): it validates the envelope's
``data`` and the settings against the plugin's own schemas, derives the canonical API root and the
scanner key from both, and finds every envelope in the scope.

It imports no Django and no ``tap_*`` app: the envelope file is read with core's settings-free
``tap.runtime_secrets`` so the observation command can run from a bare checkout. Secret material
lives only in :class:`Auth`, whose ``repr`` omits it, and no message built here contains a value.
"""

import base64
import json
import re
import unicodedata
from dataclasses import dataclass, field
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import jsonschema
import requests
from requests.auth import HTTPBasicAuth
from tap.runtime_secrets import RuntimeSecretError, SecretEnvelope, load_secret_envelope
from tap.secret_naming import SECRET_EXAMPLE_SUFFIX, SECRET_SUFFIX

from tap_plugin.anchore.scope import Settings

SCOPE = "anchore"
KIND = "anchore_api_credential"
SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "anchore_api_credential.schema.json"
SETTINGS_SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "anchore_run_configuration.schema.json"

# The documented user name an Anchore API key is presented under.
API_KEY_USER = "_api_key"

# What replaces a credential found in text an instance returned. The first candidate is used
# unless it would itself contain a form of the credential (a password that is the word
# "credential" or "REDACTED" would otherwise survive its own redaction); then the next, and as a
# last resort the match is removed.
REDACTED = "[REDACTED:credential]"
_MARKERS = (REDACTED, "[redacted]", "[#]", "#", "\u2588", "")


class CredentialError(Exception):
    """An envelope cannot be used. The message names ``anchore:<key>`` and a reason, never a value."""

    def __init__(self, qualified: str, reason: str) -> None:
        super().__init__(f"{qualified}: {reason}")
        self.qualified = qualified
        self.reason = reason


class SettingsError(Exception):
    """A run configuration's settings cannot be used. The message names where they failed, never a value."""


@dataclass(frozen=True)
class Auth:
    """How a request authenticates. ``repr`` shows only the scheme."""

    scheme: str
    _basic: tuple[str, str] | None = field(default=None, repr=False)
    _bearer: str | None = field(default=None, repr=False)

    def __repr__(self) -> str:
        return f"Auth(scheme={self.scheme!r})"

    @property
    def basic(self) -> tuple[str, str] | None:
        """(user, password) for the Basic and API-key schemes, else None."""
        return self._basic

    @property
    def bearer_header(self) -> str | None:
        """The Authorization header value for the bearer scheme, else None."""
        return f"Bearer {self._bearer}" if self._bearer is not None else None

    def _forms(self) -> tuple[str, ...]:
        """Every form this credential is sent in, longest first, so a redaction takes the whole form."""
        out: set[str] = set()
        if self._basic is not None:
            user, secret = self._basic
            out.add(secret)
            # The header exactly as requests will send it (it encodes Latin-1), and the UTF-8 encoding
            # a server might echo instead.
            try:
                prepared = requests.Request("GET", "https://redaction.invalid/").prepare()
                HTTPBasicAuth(user, secret)(prepared)
                out.add(str(prepared.headers["Authorization"]).removeprefix("Basic "))
            except UnicodeEncodeError:
                pass  # such a credential is refused at load and can never be sent in this form
            out.add(base64.b64encode(f"{user}:{secret}".encode()).decode())
        if self._bearer is not None:
            out.update({self._bearer, f"Bearer {self._bearer}"})
        return tuple(sorted((f for f in out if f), key=len, reverse=True))

    def _marker(self) -> str:
        forms = self._forms()
        return next((m for m in _MARKERS if not any(f in m for f in forms)), "")

    def redact(self, text: str) -> tuple[str, int]:
        """Replace every form of the credential in ``text``; returns the text and how many were replaced.

        Longest form first, and the replacement is chosen so that it contains no form.
        """
        marker, count = self._marker(), 0
        for form in self._forms():
            count += text.count(form)
            text = text.replace(form, marker)
        return text, count

    def redact_bytes(self, data: bytes) -> tuple[bytes, int]:
        marker, count = self._marker().encode("utf-8"), 0
        for form in (f.encode("utf-8") for f in self._forms()):
            count += data.count(form)
            data = data.replace(form, marker)
        return data, count


@dataclass(frozen=True)
class Connection:
    """One validated envelope: how to reach an Anchore instance and authenticate, with no account."""

    qualified: str
    base_url: str
    instance_name: str
    scheme: str
    ca_bundle: str | None
    auth: Auth = field(repr=False)

    def __repr__(self) -> str:
        return f"Connection(qualified={self.qualified!r}, scheme={self.scheme!r}, root={canonical_root(self.base_url)!r})"


@dataclass(frozen=True)
class Credential:
    """One validated Anchore instance and account: an envelope's connection and a configuration's settings."""

    qualified: str
    base_url: str
    instance_name: str
    account: str
    scheme: str
    ca_bundle: str | None
    annotation_excluded_keys: tuple[str, ...]
    scanner_key: str
    settings: Settings
    auth: Auth = field(repr=False)

    @property
    def plaintext(self) -> bool:
        """Whether this instance is read over plain http, so the credential and every response cross the network unencrypted."""
        return self.base_url.lower().startswith("http://")

    def redact(self, text: str) -> tuple[str, int]:
        return self.auth.redact(text)

    def mask_account(self, text: str) -> str:
        """Replace the configured account name where it stands alone (not inside another word)."""
        pattern = rf"(?<![A-Za-z0-9_-]){re.escape(self.account)}(?![A-Za-z0-9_-])"
        return re.sub(pattern, "[account]", text)

    def redact_bytes(self, data: bytes) -> tuple[bytes, int]:
        return self.auth.redact_bytes(data)

    def __repr__(self) -> str:
        return f"Credential(qualified={self.qualified!r}, instance_name={self.instance_name!r}, account={self.account!r}, scheme={self.scheme!r}, root={canonical_root(self.base_url)!r})"


def canonical_root(base_url: str) -> str:
    """The lower-cased scheme and host, the port unless it is the scheme's default, and the path as configured.

    The scheme is the one the operator wrote, http or https. The root is where the instance was
    reached, recorded on the scanner and each run; it is not the scanner's identity (scanner_key). Raises ValueError for anything that is not a plain API root: userinfo, a
    query, a fragment, a trailing slash, or a scheme other than http and https. URL paths are case-sensitive, so ``/v2`` and
    ``/V2`` are different roots.
    """
    parts = urlsplit(base_url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("base_url must be http or https")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ValueError("base_url must not carry userinfo")
    if parts.query or parts.fragment or "?" in base_url or "#" in base_url:
        raise ValueError("base_url must not carry a query or a fragment")
    host = parts.hostname
    if not host:
        raise ValueError("base_url has no host")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("base_url has an invalid port") from None
    if parts.path.endswith("/"):
        raise ValueError("base_url must not end with a slash")
    host_part = f"[{host}]" if ":" in host else host.lower()
    port_part = "" if port in (None, 443 if scheme == "https" else 80) else f":{port}"
    return f"{scheme}://{host_part}{port_part}{parts.path}"


def scanner_key(instance_name: str, account: str) -> str:
    """The key of the scanner for this instance and account (req-anchore-scope-walk-4/-5).

    A compact JSON array of the instance name the envelope declares and the account, so
    no separator can be forged by either. The address the collector connects by is not part of it:
    the same instance reached through another proxy, port or scheme is the same scanner
    (anchore-tap#106). It carries no credential.
    """
    return json.dumps([instance_name, account], separators=(",", ":"), ensure_ascii=False)


def credential_schema() -> dict[str, Any]:
    """The envelope's data schema (the collector's SECRET_KINDS entry), freshly loaded."""
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def settings_schema() -> dict[str, Any]:
    """The run configuration's settings schema (the collector's CONFIG_SCHEMA), freshly loaded."""
    return json.loads(SETTINGS_SCHEMA_PATH.read_text(encoding="utf-8"))


def _schema_reason(exc: jsonschema.ValidationError, what: str) -> str:
    """Where the data failed the schema, without the offending value."""
    where = "/".join(str(p) for p in exc.absolute_path) or "(data)"
    return f"{what} does not match the schema at {where} ({exc.validator})"


#: Unicode categories an instance name may not contain: controls (C0 and C1), format characters (bidi
#: overrides, zero-width marks) and line and paragraph separators. The name is part of every key and is
#: printed unmasked in reports, so a character that is invisible or reorders text must not enter it. The
#: schema's pattern covers the C0 and C1 controls; categories need code.
_INVISIBLE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


def connection_from_secret(qualified: str, kind: str, data: Mapping[str, Any]) -> Connection:
    """Validate an envelope's ``data`` and build its :class:`Connection`.

    Raises CredentialError naming ``anchore:<key>`` and a reason. The reason never contains a value.
    """
    if kind != KIND:
        raise CredentialError(qualified, f"kind is {kind!r}, expected {KIND!r}")
    data = dict(data)
    try:
        jsonschema.validate(data, credential_schema())
    except jsonschema.ValidationError as exc:
        raise CredentialError(qualified, _schema_reason(exc, f"data of the {KIND} envelope")) from None
    try:
        root = canonical_root(data["base_url"])
    except ValueError as exc:
        raise CredentialError(qualified, str(exc)) from None
    if any(unicodedata.category(ch) in _INVISIBLE_CATEGORIES for ch in data["instance_name"]):
        raise CredentialError(qualified, "instance_name has a control, format or separator character; it rides every key and every report")
    scheme = data["scheme"]
    secrets_to_send = [data.get(k) for k in ("username", "password", "key", "token") if data.get(k) is not None]
    for value in secrets_to_send:
        try:
            value.encode("latin-1")
        except UnicodeEncodeError:
            raise CredentialError(qualified, "a credential field has characters HTTP headers cannot carry (Latin-1 only)") from None
    if scheme == "basic":
        auth = Auth(scheme, _basic=(data["username"], data["password"]))
    elif scheme == "api_key":
        auth = Auth(scheme, _basic=(API_KEY_USER, data["key"]))
    else:
        auth = Auth(scheme, _bearer=data["token"])
    return Connection(qualified=qualified, base_url=root, instance_name=data["instance_name"], scheme=scheme, ca_bundle=data.get("ca_bundle"), auth=auth)


def connection_from_envelope(envelope: SecretEnvelope) -> Connection:
    """:func:`connection_from_secret` for an envelope file read with ``tap.runtime_secrets``; its scope must be ``anchore``."""
    if envelope.scope != SCOPE:
        raise CredentialError(envelope.qualified, f"scope is {envelope.scope!r}, expected {SCOPE!r}")
    return connection_from_secret(envelope.qualified, envelope.kind, envelope.data)


def credential_from(connection: Connection, settings: Mapping[str, Any]) -> Credential:
    """The :class:`Credential` one run uses: the envelope's connection with a configuration's settings.

    Raises SettingsError when the settings do not match the schema; the reason never contains a value.
    """
    data = dict(settings)
    try:
        jsonschema.validate(data, settings_schema())
    except jsonschema.ValidationError as exc:
        raise SettingsError(_schema_reason(exc, "the run configuration's settings")) from None
    return Credential(
        qualified=connection.qualified,
        base_url=connection.base_url,
        instance_name=connection.instance_name,
        account=data["account"],
        scheme=connection.scheme,
        ca_bundle=connection.ca_bundle,
        annotation_excluded_keys=tuple(data["annotation_excluded_keys"]),
        scanner_key=scanner_key(connection.instance_name, data["account"]),
        settings=Settings.from_data(data),
        auth=connection.auth,
    )


def discover(root: Path) -> tuple[list[Connection], list[CredentialError]]:
    """Every usable envelope in scope ``anchore`` under ``root``, and every one that is not.

    A malformed envelope fails only itself (req-anchore-connection-10). Example templates
    (``*.secret.example.json``) are never read as credentials. Used by the observation command;
    a collector run reads only the envelope its configuration names.
    """
    usable: list[Connection] = []
    errors: list[CredentialError] = []
    if not root.is_dir():
        return usable, [CredentialError(SCOPE, f"secrets root {root} is not a directory")]
    for path in sorted(root.rglob(f"*{SECRET_SUFFIX}")):
        if path.name.endswith(SECRET_EXAMPLE_SUFFIX):
            continue
        try:
            envelope = load_secret_envelope(path)
        except RuntimeSecretError:
            # A file we cannot read as an envelope may or may not be ours; report it by name only.
            errors.append(CredentialError(f"{SCOPE}:{path.name[: -len(SECRET_SUFFIX)]}", "file is not a readable secret envelope"))
            continue
        if envelope.scope != SCOPE:
            continue
        try:
            usable.append(connection_from_envelope(envelope))
        except CredentialError as exc:
            errors.append(exc)
    return usable, errors
