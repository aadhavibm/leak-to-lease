"""Destination approval precedes Vault reads and both outbound credential sinks."""

import json
from unittest.mock import MagicMock, patch

import pytest

from lease_mcp.security import compute_fingerprint
from lease_mcp.server import configure_mysql_connection, LeaseMcpError, prove_dead

URL = "{{username}}:{{password}}@tcp(mysql:3306)/petclinic"
URL_CONFIG = "LEASE_MCP_MYSQL_APPROVED_CONNECTION_URLS"
PROOF_CONFIG = "LEASE_MCP_MYSQL_APPROVED_PROOF_ENDPOINTS"


@pytest.fixture(params=["development", "production"])
def approved_destinations(monkeypatch, request):
    monkeypatch.setenv("LEASE_MCP_PROFILE", request.param)
    monkeypatch.setenv(URL_CONFIG, json.dumps([URL]))
    monkeypatch.setenv(PROOF_CONFIG, json.dumps([{"host": "127.0.0.1", "port": 3307}]))
    with patch("lease_mcp.server._load_env_config"):
        yield


@pytest.mark.parametrize("target", [
    "{{username}}:{{password}}@tcp(unapproved.example.test:3306)/petclinic",
    "{{username}}:{{password}}@tcp(mysql:3307)/petclinic",
    "{{username}}:{{password}}@tcp(localhost:3306)/petclinic",
    URL + "?timeout=1s",
])
def test_connection_substitution_is_rejected_before_vault(approved_destinations, target, caplog):
    with patch("lease_mcp.server.get_vault_client") as vault:
        with pytest.raises(LeaseMcpError, match="MYSQL_DESTINATION_NOT_APPROVED") as error:
            configure_mysql_connection("quar-test", connection_url=target)
    vault.assert_not_called()
    assert target not in str(error.value) + caplog.text


@pytest.mark.parametrize(("host", "port"), [
    ("unapproved.example.test", 3307), ("localhost", 3307),
    ("127.0.0.1", 3306), ("127.0.0.1", True),
])
def test_proof_substitution_is_rejected_before_vault_or_mysql(approved_destinations, host, port):
    with patch("lease_mcp.server.get_vault_client") as vault, patch("mysql.connector.connect") as connect:
        with pytest.raises(LeaseMcpError, match="MYSQL_DESTINATION_NOT_APPROVED"):
            prove_dead("quar-test", host=host, port=port)
    vault.assert_not_called()
    connect.assert_not_called()


@pytest.mark.parametrize("configured", [None, "not-json", "{}", "[]", "[null]", '["*"]'])
@pytest.mark.parametrize("operation", ["connection", "proof"])
def test_missing_or_invalid_policy_does_not_fall_back(approved_destinations, monkeypatch, configured, operation):
    variable = URL_CONFIG if operation == "connection" else PROOF_CONFIG
    if configured is None:
        monkeypatch.delenv(variable)
    else:
        monkeypatch.setenv(variable, configured)
    with patch("lease_mcp.server.get_vault_client") as vault, patch("mysql.connector.connect") as connect:
        with pytest.raises(LeaseMcpError, match="MYSQL_DESTINATIONS_REQUIRED|MYSQL_DESTINATIONS_INVALID"):
            if operation == "connection":
                configure_mysql_connection("quar-test", connection_url=URL)
            else:
                prove_dead("quar-test", port=3307)
    vault.assert_not_called()
    connect.assert_not_called()


@pytest.mark.parametrize("endpoint", [
    {"host": "*", "port": 3307}, {"host": "127.0.0.1", "port": True},
    {"host": "127.0.0.1", "port": 0}, {"host": "127.0.0.1", "port": 65536},
    {"host": "127.0.0.1", "port": "3307"},
    {"host": "127.0.0.1", "port": 3307, "extra": "not-allowed"},
])
def test_invalid_entries_cannot_hide_behind_an_approved_endpoint(approved_destinations, monkeypatch, endpoint):
    monkeypatch.setenv(PROOF_CONFIG, json.dumps([{"host": "127.0.0.1", "port": 3307}, endpoint]))
    with patch("lease_mcp.server.get_vault_client") as vault:
        with pytest.raises(LeaseMcpError, match="MYSQL_DESTINATIONS_INVALID"):
            prove_dead("quar-test", port=3307)
    vault.assert_not_called()


def test_approved_destination_and_tls_settings_reach_the_expected_sinks(approved_destinations):
    value = "synthetic-approved-only"
    client = MagicMock()
    client.secrets.kv.v2.read_secret_version.return_value = {
        "data": {"data": {"credential": value, "fingerprint": compute_fingerprint(value)}},
    }
    plugin = {"tls_ca": "synthetic-ca", "tls_server_name": "mysql", "tls_skip_verify": False}
    tls = {"ssl_ca": "synthetic-ca-path", "ssl_verify_cert": True, "ssl_verify_identity": True}
    with patch("lease_mcp.server.get_vault_client", return_value=client), patch(
        "lease_mcp.server._mysql_tls_options", return_value=(plugin, tls),
    ), patch("mysql.connector.connect", return_value=MagicMock()) as connect:
        configured = configure_mysql_connection("quar-test", connection_url=URL)
        proof = prove_dead("quar-test", port=3307)
    assert configured.status == "CONFIGURED"
    assert client.secrets.database.configure.call_args.kwargs["connection_url"] == URL
    assert client.secrets.database.configure.call_args.kwargs["tls_server_name"] == "mysql"
    assert connect.call_args.kwargs["host"] == "127.0.0.1"
    assert connect.call_args.kwargs["port"] == 3307
    assert all(connect.call_args.kwargs[key] == val for key, val in tls.items())
    assert proof.result == "ACCEPTED"
