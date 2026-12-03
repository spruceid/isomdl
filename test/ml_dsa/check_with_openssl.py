#!/usr/bin/env python3
"""Check the signatures of the mdoc test vectors with OpenSSL, as a second implementation.

    python3 test/ml_dsa/check_with_openssl.py

Needs an `openssl` with ML-DSA (3.5 or later) on the PATH. For each vector, OpenSSL:

- verifies the document signer certificate under the IACA certificate,
- verifies the signature of the CRL,
- verifies the signature of `issuerAuth` over its `to_be_signed` with the key of the
  document signer certificate,
- verifies the device signature over its `to_be_signed` with the device key.

It does not read CBOR: that the `to_be_signed` bytes are the ones of the COSE structures
is checked by the Rust tests.
"""
import datetime
import json
import pathlib
import subprocess
import sys
import tempfile

OIDS = {"ML-DSA-44": 17, "ML-DSA-65": 18, "ML-DSA-87": 19}


def der_length(length):
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def tlv(tag, value):
    return bytes([tag]) + der_length(len(value)) + value


def spki(parameter_set, public_key):
    """SubjectPublicKeyInfo of a raw ML-DSA public key: the OID has no parameters."""
    oid = tlv(0x06, bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, OIDS[parameter_set]]))
    return tlv(0x30, tlv(0x30, oid) + tlv(0x03, b"\x00" + public_key))


def openssl(*arguments):
    result = subprocess.run(["openssl", *arguments], capture_output=True, text=True)
    return result.returncode == 0, (result.stdout + result.stderr).strip()


def check(path):
    vector = json.loads(path.read_text())
    name = vector["parameter_set"]
    at = datetime.datetime.fromisoformat(vector["validation_time"].replace("Z", "+00:00"))
    results = []
    with tempfile.TemporaryDirectory() as directory:
        directory = pathlib.Path(directory)

        def write(file, hex_string):
            (directory / file).write_bytes(bytes.fromhex(hex_string))
            return str(directory / file)

        def pem(file, der_file, kind):
            ok, output = openssl(kind, "-inform", "DER", "-in", der_file, "-out", str(directory / file))
            assert ok, output
            return str(directory / file)

        iaca = pem("iaca.pem", write("iaca.der", vector["iaca_certificate"]), "x509")
        signer = pem("ds.pem", write("ds.der", vector["document_signer_certificate"]), "x509")
        crl = pem("crl.pem", write("crl.der", vector["crl"]), "crl")

        results.append(("document signer certificate under the IACA", openssl(
            "verify", "-CAfile", iaca, "-attime", str(int(at.timestamp())), signer)))
        # `openssl crl` exits with 0 even when the signature is wrong: read what it says.
        _, output = openssl("crl", "-in", crl, "-CAfile", iaca, "-noout")
        results.append(("CRL signature", ("verify OK" in output, output)))

        ok, output = openssl("x509", "-in", signer, "-pubkey", "-noout", "-out", str(directory / "ds-pub.pem"))
        assert ok, output
        write("device-pub.der", spki(name, bytes.fromhex(vector["keys"]["device"]["public_key"])).hex())

        for label, field, key in (
            ("issuerAuth signature", "issuer_auth", ["-inkey", str(directory / "ds-pub.pem")]),
            ("device signature", "device_signature",
             ["-keyform", "DER", "-inkey", str(directory / "device-pub.der")]),
        ):
            message = write(field + ".bin", vector[field]["to_be_signed"])
            signature = write(field + ".sig", vector[field]["signature"])
            results.append((label, openssl(
                "pkeyutl", "-verify", "-pubin", *key, "-in", message, "-sigfile", signature)))

            # The same signature over another message must not verify.
            other = write(field + ".other", vector[field]["to_be_signed"] + "00")
            ok, output = openssl(
                "pkeyutl", "-verify", "-pubin", *key, "-in", other, "-sigfile", signature)
            results.append((label + " over another message is refused", (not ok, output)))

    failed = False
    for label, (ok, output) in results:
        print(f"{name}: {'ok  ' if ok else 'FAIL'} {label}")
        if not ok:
            failed = True
            print("    " + output.replace("\n", "\n    "))
    return failed


def main():
    ok, version = openssl("version")
    print(version)
    vectors = sorted((pathlib.Path(__file__).parent / "mdoc").glob("*.json"))
    assert vectors, "no vectors"
    failed = [check(path) for path in vectors]
    sys.exit(1 if any(failed) else 0)


if __name__ == "__main__":
    main()
