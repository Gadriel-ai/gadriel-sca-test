"""
Enterprise Authentication Service — Kerberos/SPNEGO SSO endpoint.

Accepts Negotiate (SPNEGO) tokens from corporate clients and validates
them against the Active Directory / MIT Kerberos realm before issuing
an internal session token.

Stack: Flask 2.3 + krb5 0.7.1 + gssapi 1.8.2
"""

import os
import secrets

from flask import Flask, jsonify, request

from kerberos_auth import get_server_credentials, validate_spnego_token

app = Flask(__name__)

HOSTNAME = os.environ.get("KRB5_SERVICE_HOST", "auth.corp.example.com")
_server_creds = None


def _lazy_creds():
    global _server_creds
    if _server_creds is None:
        _server_creds = get_server_credentials(HOSTNAME)
    return _server_creds


@app.route("/health")
def health():
    return jsonify({"status": "ok"})


@app.route("/authenticate", methods=["POST"])
def authenticate():
    """
    POST /authenticate
    Header: Authorization: Negotiate <base64-SPNEGO-token>

    Returns a short-lived session token on success, or
    401 with a WWW-Authenticate: Negotiate challenge.
    """
    auth_header = request.headers.get("Authorization", "")

    if not auth_header.startswith("Negotiate "):
        return (
            jsonify({"error": "Negotiate token required"}),
            401,
            {"WWW-Authenticate": "Negotiate"},
        )

    spnego_b64 = auth_header[len("Negotiate "):]

    try:
        principal, output_token = validate_spnego_token(spnego_b64, _lazy_creds())
    except Exception as exc:
        app.logger.error("SPNEGO validation failed: %s", exc)
        return jsonify({"error": "Authentication failed"}), 401

    if principal is None:
        headers = {}
        if output_token:
            headers["WWW-Authenticate"] = (
                "Negotiate " + __import__("base64").b64encode(output_token).decode()
            )
        return jsonify({"error": "Authentication incomplete"}), 401

    session_token = secrets.token_hex(32)

    return jsonify(
        {
            "principal": principal,
            "session_token": session_token,
        }
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
