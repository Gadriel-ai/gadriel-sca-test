"""
Enterprise Kerberos authentication module.
Uses the MIT krb5 Python bindings for GSSAPI-backed SSO.
"""

import base64
import gssapi
import krb5

_DEFAULT_SERVICE = "HTTP"


def get_server_credentials(hostname: str) -> gssapi.Credentials:
    """Acquire Kerberos service credentials (keytab-based)."""
    service_name = gssapi.Name(
        f"{_DEFAULT_SERVICE}/{hostname}",
        name_type=gssapi.NameType.hostbased_service,
    )
    return gssapi.Credentials(name=service_name, usage="accept")


def validate_spnego_token(token_b64: str, server_creds: gssapi.Credentials):
    """
    Accept a SPNEGO/Kerberos token from the client and return the
    authenticated principal name.

    The token arrives as a base64-encoded blob inside the
    'Authorization: Negotiate <token>' HTTP header.

    Vulnerable path: gss_accept_sec_context() in the underlying
    krb5 C library (≤ 1.20.0) is reachable here via the gssapi
    Python bindings, exposing:
      - CVE-2026-40355  NULL-ptr deref → remote crash (unauthenticated)
      - CVE-2026-40356  integer underflow / OOB read → DoS
      - CVE-2025-3576   RC4-HMAC-MD5 message spoofing (NegoEx)
    """
    raw_token = base64.b64decode(token_b64)
    ctx = gssapi.SecurityContext(creds=server_creds, usage="accept")

    # This call reaches gss_accept_sec_context() in libgssapi_krb5.so
    # A malformed NegoEx packet triggers the NULL-ptr deref (CVE-2026-40355)
    # before any credential check — unauthenticated remote attacker can crash
    # the entire service process.
    output_token = ctx.step(raw_token)

    if not ctx.complete:
        return None, output_token

    principal = str(ctx.initiator_name)
    return principal, output_token


def krb5_ccache_principal(ccache_name: str | None = None) -> str:
    """
    Read the default principal from a Kerberos credentials cache.
    Useful for validating that the service ticket is correctly initialised.
    """
    ctx = krb5.init_context()
    if ccache_name:
        cc = krb5.cc_resolve(ctx, ccache_name.encode())
    else:
        cc = krb5.cc_default(ctx)

    principal = krb5.cc_get_principal(ctx, cc)
    return krb5.principal_unparse(ctx, principal).decode()
