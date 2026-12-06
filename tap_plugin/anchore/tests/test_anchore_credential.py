"""The credential envelope: validation, canonical identity, discovery (req-anchore-connection-*)."""

import json
from pathlib import Path

import pytest
from tap.runtime_secrets import SecretEnvelope

from tap_plugin.anchore import credential as cred
from tap_plugin.anchore.tests import runconfig

EXAMPLES = Path(cred.__file__).resolve().parent / "schemas" / "examples"
SECRET = "pw-not-a-real-secret-value"


def data(scheme: str = "basic", **over):
    base = {"instance_name": "anchore-test", "base_url": "https://anchore.example:8228/v2", "account": "acct", "scheme": scheme, "scope": {"running_only": False}}
    if scheme == "basic":
        base.update(username="reader", password=SECRET)
    elif scheme == "api_key":
        base.update(key=SECRET)
    else:
        base.update(token=SECRET)
    base.update(over)
    return base


def envelope(key="a", scheme="basic", payload=None, kind=cred.KIND, scope=cred.SCOPE):
    return SecretEnvelope(scope, key, kind, "test", payload if payload is not None else data(scheme), {}, Path("/nonexistent"))


def write(root: Path, key: str, payload: dict, kind=cred.KIND, scope=cred.SCOPE):
    doc = {"scope": scope, "key": key, "kind": kind, "description": "test", "data": payload}
    (root / f"{key}.secret.json").write_text(json.dumps(doc), encoding="utf-8")


class TestEnvelope:
    @pytest.mark.parametrize("scheme", ["basic", "api_key", "bearer"])
    def test_each_scheme_validates(self, scheme):
        c = runconfig.from_envelope(envelope(scheme=scheme))
        assert c.scheme == scheme and c.qualified == "anchore:a"

    def test_auth_material_per_scheme(self):
        assert runconfig.from_envelope(envelope(scheme="basic")).auth.basic == ("reader", SECRET)
        assert runconfig.from_envelope(envelope(scheme="api_key")).auth.basic == ("_api_key", SECRET)
        bearer = runconfig.from_envelope(envelope(scheme="bearer")).auth
        assert bearer.basic is None and bearer.bearer_header == f"Bearer {SECRET}"

    @pytest.mark.parametrize("scheme", ["basic", "api_key", "bearer"])
    def test_repr_never_shows_the_secret(self, scheme):
        c = runconfig.from_envelope(envelope(scheme=scheme))
        assert SECRET not in repr(c) and SECRET not in repr(c.auth) and SECRET not in str(c)

    def test_templates_validate_against_the_schema(self):
        """The shipped example envelopes and the example settings are valid once their placeholders are filled."""
        files = sorted(EXAMPLES.glob("*.secret.example.json"))
        assert len(files) == 3
        settings = json.loads((EXAMPLES / "anchore.settings.example.json").read_text(encoding="utf-8"))
        for path in files:
            doc = json.loads(path.read_text(encoding="utf-8"))
            assert doc["kind"] == cred.KIND and doc["scope"] == cred.SCOPE
            connection = cred.connection_from_envelope(SecretEnvelope(doc["scope"], doc["key"], doc["kind"], doc["description"], doc["data"], {}, path))
            assert cred.credential_from(connection, settings).account == "REPLACE_WITH_ACCOUNT_NAME"

    def test_the_envelope_holds_no_run_setting(self):
        """req-anchore-run-configuration: the account and what to read are settings; the envelope refuses them."""
        for moved in ("account", "scope", "inventory_max_age_hours", "limits", "create", "annotation_excluded_keys"):
            assert moved not in cred.credential_schema()["properties"]
            assert moved in cred.settings_schema()["required"]
        with pytest.raises(cred.CredentialError):
            cred.connection_from_envelope(envelope(payload={**runconfig.split(data())[0], "account": "acct"}))

    @pytest.mark.parametrize("mutate", [lambda d: d.update(unknown_field=1), lambda d: d.pop("account")])
    def test_invalid_settings_are_refused_without_the_value(self, mutate):
        payload = data()
        mutate(payload)
        with pytest.raises(cred.SettingsError) as err:
            runconfig.from_envelope(envelope(payload=payload))
        assert SECRET not in str(err.value)

    @pytest.mark.parametrize(
        "mutate",
        [
            lambda d: d.update(key="extra"),  # a field of another scheme
            lambda d: d.pop("password"),
            lambda d: d.update(scheme="oauth"),
            lambda d: d.update(base_url="ftp://anchore.example/v2"),
            lambda d: d.update(ca_bundle="relative/path.pem"),
        ],
    )
    def test_invalid_data_is_refused_without_the_value(self, mutate):
        payload = data()
        mutate(payload)
        with pytest.raises(cred.CredentialError) as err:
            runconfig.from_envelope(envelope(payload=payload))
        assert SECRET not in str(err.value) and err.value.qualified == "anchore:a"

    def test_wrong_kind_and_scope_are_refused(self):
        with pytest.raises(cred.CredentialError):
            runconfig.from_envelope(envelope(kind="github_pat"))
        with pytest.raises(cred.CredentialError):
            runconfig.from_envelope(envelope(scope="other"))


class TestCanonicalRoot:
    def test_scheme_and_host_are_lower_cased_and_the_path_is_not(self):
        assert cred.canonical_root("https://Anchore.Example/v2") == "https://anchore.example/v2"
        assert cred.canonical_root("https://anchore.example/V2") == "https://anchore.example/V2"

    def test_default_port_is_one_spelling(self):
        assert cred.canonical_root("https://h/v2") == cred.canonical_root("https://h:443/v2")
        assert cred.canonical_root("https://h:8228/v2") == "https://h:8228/v2"

    def test_http_is_kept_as_written_with_its_own_default_port(self):
        assert cred.canonical_root("http://Anchore.Example:8228/v2") == "http://anchore.example:8228/v2"
        assert cred.canonical_root("http://h/v2") == cred.canonical_root("http://h:80/v2") == "http://h/v2"
        assert cred.canonical_root("http://h:443/v2") == "http://h:443/v2"

    @pytest.mark.spec("req-anchore-connection-7")
    def test_the_address_is_not_part_of_the_scanner_key(self):
        """One instance reached at another port, host or scheme is one scanner (anchore-tap#106)."""
        keys = {
            runconfig.from_envelope(envelope(payload=data(base_url=url))).scanner_key
            for url in ("https://anchore.example:8228/v2", "https://localhost:3080/v2", "http://anchore.example:8228/v2", "https://anchore.example/v2")
        }
        assert keys == {cred.scanner_key(runconfig.INSTANCE, "acct")}

    @pytest.mark.spec("req-anchore-connection-7")
    def test_the_instance_name_and_the_account_are_the_scanner_key(self):
        assert cred.scanner_key("one", "a") != cred.scanner_key("two", "a")
        assert cred.scanner_key("one", "a") != cred.scanner_key("one", "b")
        assert runconfig.from_envelope(envelope(payload=data(instance_name="other"))).scanner_key == cred.scanner_key("other", "acct")

    @pytest.mark.spec("req-anchore-connection-8")
    def test_an_envelope_without_an_instance_name_is_refused(self):
        payload = runconfig.split(data())[0]
        payload.pop("instance_name")
        with pytest.raises(cred.CredentialError):
            cred.connection_from_envelope(envelope(payload=payload))

    @pytest.mark.spec("req-anchore-run-configuration-3")
    def test_settings_holding_an_instance_name_are_refused(self):
        """The name is the envelope's (ruled 2026-12-06): the settings schema does not admit it."""
        envelope_data, settings = runconfig.split(data())
        with pytest.raises(cred.SettingsError):
            cred.credential_from(cred.connection_from_envelope(envelope(payload=envelope_data)), {**settings, "instance_name": "x"})

    @pytest.mark.spec("req-anchore-connection-8")
    def test_every_configuration_using_one_envelope_has_its_name(self):
        envelope_data, settings = runconfig.split(data(instance_name="prod"))
        connection = cred.connection_from_envelope(envelope(payload=envelope_data))
        keys = {cred.credential_from(connection, {**settings, "account": account}).scanner_key for account in ("a", "b")}
        assert keys == {cred.scanner_key("prod", "a"), cred.scanner_key("prod", "b")}

    def test_plaintext_follows_the_scheme(self):
        assert runconfig.from_envelope(envelope(payload=data(base_url="http://anchore.example:8228/v2"))).plaintext is True
        assert runconfig.from_envelope(envelope()).plaintext is False

    @pytest.mark.parametrize("url", ["ftp://h/v2", "file:///v2", "https://u:p@h/v2", "http://u:p@h/v2", "https://h/v2?x=1", "https://h/v2#f", "https://h/v2/", "https:///v2", "https://h:99999/v2"])
    def test_refused_forms(self, url):
        with pytest.raises(ValueError):
            cred.canonical_root(url)

    def test_scanner_keys(self):
        """req-anchore-scope-walk-5: instance names and accounts each give their own key; nothing else does."""
        k = cred.scanner_key
        assert len({k("one", "a"), k("One", "a"), k("two", "a"), k("one", "b")}) == 4

    def test_scanner_key_carries_no_credential(self):
        c = runconfig.from_envelope(envelope())
        assert SECRET not in c.scanner_key


class TestDiscover:
    def test_each_envelope_in_scope_is_one_instance(self, tmp_path):
        write(tmp_path, "one", runconfig.split(data())[0])
        write(tmp_path, "two", runconfig.split(data(base_url="https://other.example/v2"))[0])
        write(tmp_path, "elsewhere", {"token": "x"}, kind="github_pat", scope="github_core")
        usable, errors = cred.discover(tmp_path)
        assert sorted(c.qualified for c in usable) == ["anchore:one", "anchore:two"] and errors == []

    def test_a_malformed_envelope_fails_only_itself(self, tmp_path):
        write(tmp_path, "good", runconfig.split(data())[0])
        write(tmp_path, "bad", runconfig.split(data(scheme="api_key", username="x"))[0])
        usable, errors = cred.discover(tmp_path)
        assert [c.qualified for c in usable] == ["anchore:good"]
        assert [e.qualified for e in errors] == ["anchore:bad"] and SECRET not in str(errors[0])

    def test_an_envelope_in_the_old_combined_shape_is_refused(self, tmp_path):
        """The account and the run settings moved to the run configuration; an envelope still holding them fails."""
        write(tmp_path, "old", data())
        usable, errors = cred.discover(tmp_path)
        assert usable == [] and [e.qualified for e in errors] == ["anchore:old"]

    def test_two_envelopes_for_one_instance_are_both_usable(self, tmp_path):
        """Which account each reads is its configuration's, so one root in two envelopes is not a duplicate."""
        write(tmp_path, "first", runconfig.split(data(base_url="https://H.example/v2"))[0])
        write(tmp_path, "second", runconfig.split(data(base_url="https://h.example:443/v2"))[0])
        usable, errors = cred.discover(tmp_path)
        assert len(usable) == 2 and errors == []

    def test_example_templates_are_never_read_as_credentials(self, tmp_path):
        for template in EXAMPLES.glob("*.secret.example.json"):
            (tmp_path / template.name).write_text(template.read_text(encoding="utf-8"), encoding="utf-8")
        assert cred.discover(tmp_path) == ([], [])

    def test_a_missing_root_is_an_error_not_an_empty_success(self, tmp_path):
        usable, errors = cred.discover(tmp_path / "nope")
        assert usable == [] and len(errors) == 1

    def test_no_credential_pattern_was_added_for_these_credentials(self):
        """req-anchore-connection-11: these credentials are recorded as undetectable by the scanner."""
        import tap.credential_patterns as patterns

        text = " ".join(str(p) for p in patterns.CREDENTIAL_PATTERNS).lower()
        assert "anchore" not in text and "_api_key" not in text


class TestRedactionCannotReproduceTheCredential:
    @pytest.mark.parametrize("secret", ["credential", "REDACTED", "[REDACTED:credential]", "redacted", "[redacted]", "#", "[", "\u2588", "a", "Bearer"])
    def test_the_replacement_never_contains_the_credential(self, secret):
        auth = cred.Auth("basic", _basic=("u", secret))
        text, n = auth.redact(f"before {secret} after {secret}")
        assert n >= 2
        for form in auth._forms():
            assert form not in text
        data, m = auth.redact_bytes(f"x{secret}y".encode())
        assert m >= 1 and all(form.encode() not in data for form in auth._forms())

    def test_an_ordinary_secret_is_replaced_by_the_labelled_marker(self):
        auth = cred.Auth("basic", _basic=("u", SECRET))
        assert auth.redact(f"x {SECRET} y")[0] == f"x {cred.REDACTED} y"


class TestLatinOneCredentials:
    """requests sends Basic credentials as Latin-1; redaction must cover the bytes actually sent."""

    def test_the_form_redacted_is_the_header_requests_sends(self):
        import requests
        from requests.auth import HTTPBasicAuth

        auth = cred.Auth("basic", _basic=("us\u00e9r", "p\u00e4ss\u00e9"))
        prepared = requests.Request("GET", "https://x.invalid/").prepare()
        HTTPBasicAuth("us\u00e9r", "p\u00e4ss\u00e9")(prepared)
        sent = prepared.headers["Authorization"]
        text, n = auth.redact(f"echo: {sent}")
        assert n >= 1 and sent.removeprefix("Basic ") not in text

    def test_a_character_headers_cannot_carry_is_refused_at_load(self):
        with pytest.raises(cred.CredentialError) as err:
            runconfig.from_envelope(envelope(payload=data(password="pw\u20ac")))
        assert "Latin-1" in str(err.value) and "pw" not in str(err.value)

    def test_a_latin_one_secret_loads(self):
        assert runconfig.from_envelope(envelope(payload=data(password="p\u00e9"))).auth.basic == ("reader", "p\u00e9")


class TestAccountMask:
    def test_a_standalone_account_name_is_masked_and_a_longer_word_is_not(self):
        c = runconfig.from_envelope(envelope(payload=data(account="acct")))
        assert c.mask_account("v acct x acct, acct-2 acctual (acct)") == "v [account] x [account], acct-2 acctual ([account])"


class TestWhatTheMaskerHides:
    """Core masks every envelope string unless the kind's schema marks it ``"x-tap-secret": false``
    (req-tap-cares-secrets-masker-6). The name, the address, the scheme and the CA path are not
    secret and must read in run reports; the credential fields stay masked."""

    @pytest.fixture(autouse=True)
    def _clean_masker(self):
        from tap import secret_masker

        secret_masker._reset_for_testing()
        yield
        secret_masker._reset_for_testing()

    @pytest.mark.spec("req-anchore-connection-8")
    def test_the_instance_name_and_address_read_and_the_password_does_not(self):
        from tap import secret_masker

        payload = runconfig.split(data(instance_name="prod-anchore", ca_bundle="/etc/ssl/anchore-ca.pem"))[0]
        secret_masker.declare_kind_schema(cred.KIND, cred.credential_schema())
        secret_masker.register_secret_data(cred.KIND, payload)
        text = secret_masker.mask(f"prod-anchore at https://anchore.example:8228/v2 via basic, trusting /etc/ssl/anchore-ca.pem, password {SECRET}")
        assert "prod-anchore" in text and "https://anchore.example:8228/v2" in text and "/etc/ssl/anchore-ca.pem" in text
        assert SECRET not in text and "REDACTED" in text

    def test_only_those_four_fields_are_marked(self):
        marked = {k for k, v in cred.credential_schema()["properties"].items() if v.get("x-tap-secret") is False}
        assert marked == {"instance_name", "base_url", "scheme", "ca_bundle"}


@pytest.mark.spec("req-anchore-connection-10")
@pytest.mark.parametrize("name", ["", "a\nb", "a\x7fb", "a\x85b", "a\x9fb", "a\u202eb", "a\u200bb", "a\u2028b", "a\u2029b", "a\ufeffb"])
def test_an_instance_name_with_a_control_character_is_refused(name):
    """The name rides every key and every report, so no control, format or separator character (Cc, Cf, Zl, Zp) may enter it."""
    payload = runconfig.split(data(instance_name=name))[0]
    with pytest.raises(cred.CredentialError):
        cred.connection_from_envelope(envelope(payload=payload))


def test_an_ordinary_unicode_instance_name_is_accepted():
    payload = runconfig.split(data(instance_name="prod-anchore · east"))[0]
    assert cred.connection_from_envelope(envelope(payload=payload)).instance_name == "prod-anchore · east"
