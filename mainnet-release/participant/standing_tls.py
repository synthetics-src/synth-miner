"""Authenticate renewable Mainnet work certificates using the key in the attested membership."""
import asyncio
import hashlib
import ipaddress
import ssl
import subprocess


def public_key_digest(der):
    if not isinstance(der, bytes) or not 0 < len(der) <= 8192:
        raise ValueError("Unexpected work certificate.")
    def openssl(args, data):
        out = subprocess.run(["/usr/bin/openssl", *args], input=data, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=5)
        if out.returncode or not 0 < len(out.stdout) <= 8192:
            raise ValueError("Invalid work certificate.")
        return out.stdout
    pem = openssl(["x509", "-inform", "DER", "-pubkey", "-noout"], der)
    key = openssl(["pkey", "-pubin", "-outform", "DER"], pem)
    return hashlib.sha256(key).hexdigest()


async def presented_certificate(host, port):
    # Only public certificate bytes are collected on this connection. No application data or client identity.
    addr = ipaddress.ip_address(host)
    literal = str(addr) if addr.version == 4 else "[" + str(addr) + "]"
    proc = await asyncio.create_subprocess_exec(
        "/usr/bin/openssl", "s_client", "-connect", f"{literal}:{port}", "-showcerts", "-tls1_3",
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, limit=24576)
    begin = b"-----BEGIN CERTIFICATE-----"
    end = b"-----END CERTIFICATE-----"
    try:
        report = await asyncio.wait_for(proc.stdout.readuntil(end), 8)
        start = report.find(begin)
        if start < 0 or len(report) - start > 12000:
            raise ValueError("Invalid public work certificate.")
        return ssl.PEM_cert_to_DER_cert(report[start:].decode("ascii"))
    except asyncio.IncompleteReadError:
        raise ConnectionError("Work certificate temporarily unavailable.") from None
    finally:
        if proc.returncode is None:
            try:proc.kill()
            except ProcessLookupError:pass
        await proc.communicate()


async def connect(host, port, expected_key):
    # The registered key selects a single trust anchor for the real TLS connection.
    for attempt in range(2):
        der = await presented_certificate(host, port)
        if public_key_digest(der) != expected_key:
            raise ssl.SSLCertVerificationError("Work service identity changed.")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_verify_locations(cadata=der)
        context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port, ssl=context, server_hostname=host, limit=16384), 12)
            if writer.get_extra_info("ssl_object").getpeercert(binary_form=True) == der:
                return reader, writer
            writer.close()
            await writer.wait_closed()
            raise ssl.SSLCertVerificationError("Work certificate changed during connection.")
        except ssl.SSLCertVerificationError:
            if attempt:
                raise
            # Renewal can replace a leaf between discovery and connection. Authenticate again from scratch.
