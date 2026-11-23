#!/usr/bin/env python3
"""Verifies a Cayk certificate request, offline.

A request is the three files Save Request… puts in a zip archive: an SSH public key, the
YubiKey's attestation of it, and an App Attest assertion over that attestation. The format and
the checks made here are described in docs/certificate-request.md.

    verify-request.py yubikey-12345678-9A-request.zip

The argument is the archive or a folder holding the three files. Exits 0 when every check passes
and 1 when one fails. Needs Python 3.9 and the `cryptography` package, version 40 or later.
"""

import argparse
import base64
import datetime
import hashlib
import json
import sys
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

# The App ID of caykd as this repository builds it: the team identifier, then the bundle
# identifier. A build under another team has another, and is not this Cayk.
DEFAULT_APP_ID = "TBB7ALYZ7D.org.theta44.cayk.daemon"

# What every Cayk App Attest key's attestation is bound to. See AppAttestation in CaykXPC.
KEY_ATTESTATION_CLIENT_DATA = b"cayk-appattest-key-v1"

YUBICO_EXTENSIONS = "1.3.6.1.4.1.41482.3"
APPLE_NONCE_EXTENSION = "1.2.840.113635.100.8.2"

PIN_POLICIES = {1: "never", 2: "once", 3: "always", 4: "match once", 5: "match always"}
TOUCH_POLICIES = {1: "never", 2: "always", 3: "cached"}

# Apple App Attestation Root CA, from https://www.apple.com/certificateauthority/
# SHA-256 fingerprint:
# 1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32
APPLE_APP_ATTESTATION_ROOT = b"""\
-----BEGIN CERTIFICATE-----
MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
oyFraWVIyd/dganmrduC1bmTBGwD
-----END CERTIFICATE-----
"""

# The authorities that sign the certificate in a YubiKey's slot F9, the same four caykd pins in
# YubicoPIVRoot.swift and YubicoPIVAttestationCAs.swift: Yubico PIV Root CA Serial 263751, then
# Yubico PIV Attestation A 1, B 1 and B2 1. The last three are pinned in place of Yubico
# Attestation Root 1 above them, which also signs authorities that attest no PIV key.
YUBICO_PIV_AUTHORITIES = b"""\
-----BEGIN CERTIFICATE-----
MIIDFzCCAf+gAwIBAgIDBAZHMA0GCSqGSIb3DQEBCwUAMCsxKTAnBgNVBAMMIFl1
YmljbyBQSVYgUm9vdCBDQSBTZXJpYWwgMjYzNzUxMCAXDTE2MDMxNDAwMDAwMFoY
DzIwNTIwNDE3MDAwMDAwWjArMSkwJwYDVQQDDCBZdWJpY28gUElWIFJvb3QgQ0Eg
U2VyaWFsIDI2Mzc1MTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAMN2
cMTNR6YCdcTFRxuPy31PabRn5m6pJ+nSE0HRWpoaM8fc8wHC+Tmb98jmNvhWNE2E
ilU85uYKfEFP9d6Q2GmytqBnxZsAa3KqZiCCx2LwQ4iYEOb1llgotVr/whEpdVOq
joU0P5e1j1y7OfwOvky/+AXIN/9Xp0VFlYRk2tQ9GcdYKDmqU+db9iKwpAzid4oH
BVLIhmD3pvkWaRA2H3DA9t7H/HNq5v3OiO1jyLZeKqZoMbPObrxqDg+9fOdShzgf
wCqgT3XVmTeiwvBSTctyi9mHQfYd2DwkaqxRnLbNVyK9zl+DzjSGp9IhVPiVtGet
X02dxhQnGS7K6BO0Qe8CAwEAAaNCMEAwHQYDVR0OBBYEFMpfyvLEojGc6SJf8ez0
1d8Cv4O/MA8GA1UdEwQIMAYBAf8CAQEwDgYDVR0PAQH/BAQDAgEGMA0GCSqGSIb3
DQEBCwUAA4IBAQBc7Ih8Bc1fkC+FyN1fhjWioBCMr3vjneh7MLbA6kSoyWF70N3s
XhbXvT4eRh0hvxqvMZNjPU/VlRn6gLVtoEikDLrYFXN6Hh6Wmyy1GTnspnOvMvz2
lLKuym9KYdYLDgnj3BeAvzIhVzzYSeU77/Cupofj093OuAswW0jYvXsGTyix6B3d
bW5yWvyS9zNXaqGaUmP3U9/b6DlHdDogMLu3VLpBB9bm5bjaKWWJYgWltCVgUbFq
Fqyi4+JE014cSgR57Jcu3dZiehB6UtAPgad9L5cNvua/IWRmm+ANy3O2LH++Pyl8
SREzU8onbBsjMg9QDiSf5oJLKvd/Ren+zGY7
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDSTCCAjGgAwIBAgIUSiefkiKiicP9B63XwO7fKqevCkQwDQYJKoZIhvcNAQEL
BQAwLjEsMCoGA1UEAwwjWXViaWNvIEF0dGVzdGF0aW9uIEludGVybWVkaWF0ZSBB
IDEwIBcNMjQxMjAxMDAwMDAwWhgPOTk5OTEyMzEyMzU5NTlaMCUxIzAhBgNVBAMM
Gll1YmljbyBQSVYgQXR0ZXN0YXRpb24gQSAxMIIBIjANBgkqhkiG9w0BAQEFAAOC
AQ8AMIIBCgKCAQEAyGCyrZjNrdPfChdDe4JWd+4TMLr8nbugcKJz12egglWi7oy5
L9GT99/if9i1OrONdpEt0YrCa+qMb+dJJ0WUa8M5zXYnUDpn72vhFjH+Anb9P9+v
+ZrRqaj/jnR/MYP7NpVpeLHiH2dRCe/PX/NH1XE41GvdUEncDtqUUGaXUea0DfDY
McRDpPT2Qn5e8rn9FjzDA37SbOVuws5VlFTDzDdqR0FnqeWeIW0DFu17rzCqXcaB
VRDnQLTc5EEPDTpiRrQE/Ag+7Wg9ieLrueos75YMQ1EIkfjL49OBVogU1A7kwRGv
OnG8l7sYaY8LZ2b5FROe2hKqmsIy600qjn6b/QIDAQABo2YwZDAdBgNVHQ4EFgQU
hAuLXXtpQVBkcsbqyFlj6LVAadgwHwYDVR0jBBgwFoAUIChQIRukWlvoU8udncXk
/Gwveh8wEgYDVR0TAQH/BAgwBgEB/wIBATAOBgNVHQ8BAf8EBAMCAYYwDQYJKoZI
hvcNAQELBQADggEBAFxL/2oFjxkLh2KVnFKdhy7Nf7MmEfYXDDFSx1rFDn445jHO
UP5kxQPbZc9r53jdvL5W0SQBqBjqA95PYh0r1CPMFsFJdiFXli8Hf3NQ0bTkeFSN
G3LsQCOKMb+o2WjYU3vHkRVjKgKGLxysxxKxGfMUcXdJ0qM6ZVeRHehC2zy7XuI6
TQn7/V0ZHXjk7So7dUV55xQde094/3cCTnh9Q3j2aqMjkGx6tDboCsz/+W+tne7W
nMHG92ZiAAmOkP2bABjan461Qty/qBXPHomkfjqNbjUTluPXiMLYKCXHIyKwdkX6
cphouSMU3QOTsb35Y2PeWNk54xu+Eds/3nhRMso=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDSTCCAjGgAwIBAgIUWVf2oJG+t1qP8t8TicWgJ2KYan4wDQYJKoZIhvcNAQEL
BQAwLjEsMCoGA1UEAwwjWXViaWNvIEF0dGVzdGF0aW9uIEludGVybWVkaWF0ZSBC
IDEwIBcNMjQxMjAxMDAwMDAwWhgPOTk5OTEyMzEyMzU5NTlaMCUxIzAhBgNVBAMM
Gll1YmljbyBQSVYgQXR0ZXN0YXRpb24gQiAxMIIBIjANBgkqhkiG9w0BAQEFAAOC
AQ8AMIIBCgKCAQEAv7WBL9/5AKxSpCMoL63183WqRtFrOHY7tdyuGtoidoYWQrxV
aV9S+ZwH0aynh0IzD5A/PvCtuxdtL5w2cAI3tgsborOlEert4IZ904CZQfq3ooar
1an/wssbtMpPOQkC3MQiqrUyHlFS2BTbuwbBXY66lSVX/tGRuUgnBdfBJtcQKS6M
O4bU5ndPQqhGPyzcyY1LvlfzK7KJ1r/bixCRFqjhJRnPs0Czpg6rkRrFgC6cd5bK
1UgTsJy+3wrIqkv4CeV3EhSVnhnQjZgIrdIcI5WZ8T1Oq3OhMlWmY0K0dy/oZdP/
bpbG2qbyHLa6gprLT/qChQWLmffxn6D2DAB1zQIDAQABo2YwZDAdBgNVHQ4EFgQU
M0Nt3QHo7eGzaKMZn2SmXT74vpcwHwYDVR0jBBgwFoAU6rdCkJ4Me2R621R8A7p8
Tp/YoWEwEgYDVR0TAQH/BAgwBgEB/wIBATAOBgNVHQ8BAf8EBAMCAYYwDQYJKoZI
hvcNAQELBQADggEBAI0HwoS84fKMUyIof1LdUXvyeAMmEwW7+nVETvxNNlTMuwv7
zPJ4XZAm9Fv95tz9CqZBj6l1PAPQn6Zht9LQA92OF7W7buuXuxuusBTgLM0C1iX2
CGXqY/k/uSNvi3ZYfrpd44TIrfrr8bCG9ux7B5ZCRqb8adDUm92Yz3lK1aX2M6Cw
jC9IZVTXQWhLyP8Ys3p7rb20CO2jJzV94deJ/+AsEb+bnCQImPat1GDKwrBosar+
BxtU7k6kgkxZ0G384O59GFXqnwkbw2b5HhORvOsX7nhOUhePFufzi1vT1g8Tzbwr
+TUfTwo2biKHHcI762KGtp8o6Bcv5y8WgExFuWY=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIDRjCCAjCgAwIBAgIUM6Hs259YBTYRAMg98ZZlv/CDyO0wCwYJKoZIhvcNAQEL
MC4xLDAqBgNVBAMMI1l1YmljbyBBdHRlc3RhdGlvbiBJbnRlcm1lZGlhdGUgQiAx
MCAXDTI1MDgwMTAwMDAwMFoYDzk5OTkxMjMxMjM1OTU5WjAmMSQwIgYDVQQDDBtZ
dWJpY28gUElWIEF0dGVzdGF0aW9uIEIyIDEwggEiMA0GCSqGSIb3DQEBAQUAA4IB
DwAwggEKAoIBAQCxqNa82XHPD/QMqYffF8K4a9aoJIV7SU9NKXu3hBh+6nF0/HPP
UtSu/ChTdPoCk1Li2Sz7gkWzijJVCCSo6uRgRT2sUoTb8xjKo80N5QxAC3TVNRpA
lGh4Ba5KxamnXrf6s78tB73oTlTkMBUehVwvbQZGRpst00w58SxDP0nF7rO6qF+h
8M+kV4ycd8zUssMq6yxWhDAUZ+gT4l0SwvBEvUiJ8q7phFGJPyMjrKy1bifC50GW
xdLLJq7WRswaNxOsQ8hqJVRsoQ9pnZDCvo2WRkTzi3UrPPp5Soyy+aUOlNs0gwFu
07H75Gnswet+wffpeDFXZM2ITH3SN0LrpairAgMBAAGjZjBkMB0GA1UdDgQWBBSe
IRwEGD3d5SgceJxQn/ztOZHuVjAfBgNVHSMEGDAWgBTqt0KQngx7ZHrbVHwDunxO
n9ihYTASBgNVHRMBAf8ECDAGAQH/AgEBMA4GA1UdDwEB/wQEAwIBhjALBgkqhkiG
9w0BAQsDggEBAKK+IxeMsYsfqbLZ/Ld82tHWddLLlbXBaQojmRSDNHlBGbOvuQZg
rnbafjIEyb+Uv1+TdJnn5cV1P/MBSfJLBPqBuhKZ3lk4460CWRmcIKsxVRe0V5+V
bGCzLKpWtlrEBVkFTSbBQk4FQNVYw5pR4UzRIambsRyyGsyN0gppGyxyCqAR8/Od
GI+sUWh+VxFSlSpvaDT9GBGBN6eG0WMAZlEdu9k/tphesazHeK6MvXP6tBnb4DCd
09DUZeon7D8m1drYyw5kOjqgm1E3HPkNx4856iTdY7nAuVQ++i0hUhaJpc/5HZbw
wdlqXnmZ+XRIGSDLn2KKoxSWziowEvlU+04=
-----END CERTIFICATE-----
"""


class Failure(Exception):
    """A check that did not pass."""


def require(condition, message):
    if not condition:
        raise Failure(message)


def sha256(data):
    return hashlib.sha256(data).digest()


def utc(moment):
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def not_before(certificate):
    # The _utc properties came with cryptography 42, which deprecated the others.
    if hasattr(certificate, "not_valid_before_utc"):
        return certificate.not_valid_before_utc
    return certificate.not_valid_before.replace(tzinfo=datetime.timezone.utc)


def not_after(certificate):
    if hasattr(certificate, "not_valid_after_utc"):
        return certificate.not_valid_after_utc
    return certificate.not_valid_after.replace(tzinfo=datetime.timezone.utc)


def is_valid_at(certificate, moment):
    return not_before(certificate) <= moment <= not_after(certificate)


def is_issued_by(certificate, issuer):
    """Whether `issuer` is named as the issuer of `certificate` and its key signed it."""
    try:
        certificate.verify_directly_issued_by(issuer)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def extension(certificate, oid):
    """The raw value of the extension `oid`, or None."""
    for item in certificate.extensions:
        if item.oid.dotted_string == oid:
            return item.value.value
    return None


def decode_cbor(data):
    """Decodes the CBOR that App Attest writes: integers, strings, arrays and maps."""

    def item(at):
        require(at < len(data), "The CBOR ends early.")
        major, info = data[at] >> 5, data[at] & 0x1F
        at += 1
        if info < 24:
            value = info
        elif info in (24, 25, 26, 27):
            size = 1 << (info - 24)
            require(at + size <= len(data), "The CBOR ends early.")
            value = int.from_bytes(data[at : at + size], "big")
            at += size
        else:
            raise Failure("The CBOR uses an encoding App Attest does not.")
        if major == 0:
            return value, at
        if major == 1:
            return -1 - value, at
        if major in (2, 3):
            require(at + value <= len(data), "The CBOR ends early.")
            raw = data[at : at + value]
            return (raw if major == 2 else raw.decode("utf-8")), at + value
        if major == 4:
            items = []
            for _ in range(value):
                element, at = item(at)
                items.append(element)
            return items, at
        if major == 5:
            pairs = {}
            for _ in range(value):
                key, at = item(at)
                pairs[key], at = item(at)
            return pairs, at
        raise Failure("The CBOR uses a type App Attest does not.")

    try:
        value, end = item(0)
    except (RecursionError, UnicodeDecodeError, TypeError) as error:
        raise Failure(f"The CBOR is malformed: {error}") from None
    require(end == len(data), "The CBOR is followed by something else.")
    return value


def read_request(path):
    """The request's three files, as bytes, from an archive or a folder."""
    if path.is_dir():
        files = {item.name: item.read_bytes() for item in path.iterdir() if item.is_file()}
    else:
        try:
            with zipfile.ZipFile(path) as archive:
                files = {Path(name).name: archive.read(name) for name in archive.namelist() if not name.endswith("/")}
        except (zipfile.BadZipFile, OSError) as error:
            raise Failure(f"{path} can't be read as a zip archive: {error}") from None

    def only(what, matches):
        names = [name for name in files if matches(name)]
        require(len(names) == 1, f"Expected one {what}, found {len(names)}.")
        return names[0], files[names[0]]

    return {
        # A certificate ssh-keygen -s has since written beside the key is not the key.
        "public key": only("public key (.pub)", lambda name: name.endswith(".pub") and not name.endswith("-cert.pub")),
        "attestation": only("attestation (-attestation.pem)", lambda name: name.endswith("-attestation.pem")),
        "App Attest": only("App Attest file (-appattest.json)", lambda name: name.endswith("-appattest.json")),
    }


def verify_yubikey(public_key_line, pem, authorities, now, report):
    """The YubiKey's attestation, and that it is of the public key."""
    try:
        certificates = x509.load_pem_x509_certificates(pem)
    except ValueError as error:
        raise Failure(f"The attestation file holds no certificates: {error}") from None
    require(len(certificates) == 2, f"The attestation file holds {len(certificates)} certificates, not 2.")
    slot, signer = certificates

    authority = next((item for item in authorities if is_issued_by(signer, item)), None)
    require(authority is not None, "The certificate from slot F9 is not signed by a Yubico PIV attestation authority.")
    require(is_issued_by(slot, signer), "The key's attestation is not signed by the certificate from slot F9.")
    for name, certificate in (("authority", authority), ("slot F9", signer), ("attestation", slot)):
        require(is_valid_at(certificate, now), f"The {name} certificate is not valid now.")
    report("YubiKey attestation chains to", authority.subject.rfc4514_string())

    fields = public_key_line.split()
    require(len(fields) >= 2, "The public key file is not one SSH public key.")
    try:
        attested = slot.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    except (ValueError, TypeError):
        raise Failure("The attested key is of a type SSH has no encoding for.") from None
    require(attested.split() == [field.encode() for field in fields[:2]], "The attestation is for a different key from the public key file.")
    blob = base64.b64decode(fields[1])
    report("Public key", f"{fields[0]} SHA256:{base64.b64encode(sha256(blob)).decode().rstrip('=')}")
    if len(fields) > 2:
        report("Comment", " ".join(fields[2:]))

    serial = extension(slot, YUBICO_EXTENSIONS + ".7")
    policy = extension(slot, YUBICO_EXTENSIONS + ".8")
    firmware = extension(slot, YUBICO_EXTENSIONS + ".3")
    require(serial is not None and policy is not None, "The attestation lacks Yubico's serial number or policy extension.")
    # A DER INTEGER: its tag, a short length, then the magnitude.
    require(len(serial) > 2 and serial[0] == 0x02 and serial[1] == len(serial) - 2, "The serial number extension is malformed.")
    require(len(policy) == 2, "The policy extension is malformed.")
    report("YubiKey serial number", int.from_bytes(serial[2:], "big"))
    if firmware is not None and len(firmware) == 3:
        report("Firmware", ".".join(str(part) for part in firmware))
    report("Slot", slot.subject.rfc4514_string())
    report("PIN policy", PIN_POLICIES.get(policy[0], f"unknown ({policy[0]})"))
    report("Touch policy", TOUCH_POLICIES.get(policy[1], f"unknown ({policy[1]})"))
    # A YubiKey gives every attestation a new serial number: record it to refuse a replay.
    report("Attestation certificate serial", format(slot.serial_number, "X"))


def verify_app_attest(contents, pem, root, app_id, allow_development, now, report):
    """Apple's attestation of Cayk's key, and that key's assertion over the YubiKey's attestation."""
    try:
        fields = json.loads(contents)
        key_id = base64.b64decode(fields["keyId"], validate=True)
        attestation = decode_cbor(base64.b64decode(fields["attestationObject"], validate=True))
        assertion = decode_cbor(base64.b64decode(fields["assertionObject"], validate=True))
    except (ValueError, KeyError, TypeError) as error:
        raise Failure(f"The App Attest file is malformed: {error!r}") from None
    app_id_hash = sha256(app_id.encode())

    # The key's attestation, as Apple's "Validating apps that connect to your server" has it.
    try:
        require(attestation["fmt"] == "apple-appattest", "The attestation object is not App Attest's.")
        chain = [x509.load_der_x509_certificate(der) for der in attestation["attStmt"]["x5c"]]
        authenticator_data = attestation["authData"]
        require(isinstance(authenticator_data, bytes), "The attestation object's authenticator data is malformed.")
    except (KeyError, TypeError, ValueError) as error:
        raise Failure(f"The attestation object is malformed: {error!r}") from None
    require(len(chain) == 2, f"The attestation object holds {len(chain)} certificates, not 2.")
    credential, intermediate = chain
    require(is_issued_by(intermediate, root), "The App Attest intermediate is not signed by Apple's App Attestation Root CA.")
    require(is_issued_by(credential, intermediate), "The App Attest key's certificate is not signed by Apple's intermediate.")
    for name, certificate in (("root", root), ("intermediate", intermediate)):
        require(is_valid_at(certificate, now), f"Apple's App Attest {name} certificate is not valid now.")
    # The key's certificate lasts three days, and a request may be verified long after the key
    # was attested, so it is checked as of its own first day.
    require(is_valid_at(intermediate, not_before(credential)), "The App Attest key was certified outside its issuer's lifetime.")
    # Apple dates the certificate from a day before it attests the key, and for three days.
    report("App Attest key certificate", f"{utc(not_before(credential))} to {utc(not_after(credential))}")
    if not is_valid_at(credential, now):
        report("Note", "that certificate has expired, as is usual: it was checked as of its first day")

    nonce = sha256(authenticator_data + sha256(KEY_ATTESTATION_CLIENT_DATA))
    # SEQUENCE { [1] { OCTET STRING nonce } }
    expected = bytes([0x30, 0x24, 0xA1, 0x22, 0x04, 0x20]) + nonce
    require(extension(credential, APPLE_NONCE_EXTENSION) == expected, "The App Attest key's attestation is not bound to Cayk's client data.")

    public_key = credential.public_key()
    require(isinstance(public_key, ec.EllipticCurvePublicKey), "The App Attest key is not an elliptic curve key.")
    point = public_key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    require(sha256(point) == key_id, "keyId is not the hash of the attested key.")

    require(len(authenticator_data) >= 55, "The attestation object's authenticator data is too short.")
    require(authenticator_data[:32] == app_id_hash, f"The App Attest key belongs to another app, not {app_id}.")
    require(int.from_bytes(authenticator_data[33:37], "big") == 0, "The attestation's counter is not 0.")
    aaguid = authenticator_data[37:53]
    if aaguid == b"appattest" + bytes(7):
        environment = "production"
    elif aaguid == b"appattestdevelop":
        environment = "development"
        require(allow_development, "The App Attest key is from Apple's development environment. Pass --allow-development to accept it.")
    else:
        raise Failure("The App Attest key's environment is not one of Apple's.")
    length = int.from_bytes(authenticator_data[53:55], "big")
    require(authenticator_data[55 : 55 + length] == key_id, "The attestation's credential is not keyId.")
    report("App Attest app", app_id)
    report("App Attest environment", environment)
    report("App Attest keyId", fields["keyId"])

    # The assertion over the YubiKey's attestation, byte for byte as the file holds it.
    try:
        signature = assertion["signature"]
        assertion_data = assertion["authenticatorData"]
        require(isinstance(signature, bytes) and isinstance(assertion_data, bytes), "The assertion object is malformed.")
    except (KeyError, TypeError) as error:
        raise Failure(f"The assertion object is malformed: {error!r}") from None
    try:
        public_key.verify(signature, sha256(assertion_data + sha256(pem)), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise Failure("The assertion is not the App Attest key's signature over this attestation file.") from None
    require(len(assertion_data) >= 37, "The assertion's authenticator data is too short.")
    require(assertion_data[:32] == app_id_hash, "The assertion is for another app.")
    counter = int.from_bytes(assertion_data[33:37], "big")
    require(counter > 0, "The assertion's counter is 0.")
    # The count of assertions this Mac's key has made, which orders its requests.
    report("App Attest counter", counter)


def main():
    parser = argparse.ArgumentParser(description="Verify a Cayk certificate request offline.")
    parser.add_argument("request", type=Path, help="the request's zip archive, or a folder holding its three files")
    parser.add_argument("--app-id", default=DEFAULT_APP_ID, help="the App ID of the caykd to accept (default: %(default)s)")
    parser.add_argument("--allow-development", action="store_true", help="accept an App Attest key from Apple's development environment")
    parser.add_argument("--yubico-ca", type=Path, action="append", metavar="PEM", help="trust these PIV attestation authorities in place of the pinned ones; may be repeated")
    parser.add_argument("--apple-root", type=Path, metavar="PEM", help="trust this root in place of the pinned Apple App Attestation Root CA")
    arguments = parser.parse_args()

    def report(name, value):
        print(f"  {name}: {value}")

    try:
        authorities = x509.load_pem_x509_certificates(
            b"".join(path.read_bytes() for path in arguments.yubico_ca) if arguments.yubico_ca else YUBICO_PIV_AUTHORITIES
        )
        root = x509.load_pem_x509_certificate(arguments.apple_root.read_bytes() if arguments.apple_root else APPLE_APP_ATTESTATION_ROOT)
        files = read_request(arguments.request)
        now = datetime.datetime.now(datetime.timezone.utc)
        for what, (name, _) in files.items():
            print(f"{what}: {name}")
        try:
            public_key_line = files["public key"][1].decode("utf-8")
        except UnicodeDecodeError:
            raise Failure("The public key file is not text.") from None
        pem = files["attestation"][1]
        print("YubiKey attestation")
        verify_yubikey(public_key_line, pem, authorities, now, report)
        print("App Attest")
        verify_app_attest(files["App Attest"][1], pem, root, arguments.app_id, arguments.allow_development, now, report)
    except (Failure, OSError, ValueError) as failure:
        # What passed before it is on standard output, and comes first.
        sys.stdout.flush()
        print(f"FAILED: {failure}", file=sys.stderr)
        return 1
    print("Verified. Record the attestation certificate serial, then sign the public key with ssh-keygen -s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
