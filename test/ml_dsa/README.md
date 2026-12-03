# ML-DSA test vectors

Test vectors for ML-DSA (FIPS 204) in an ISO/IEC 18013-5 mdoc. ISO/IEC 18013-5 does not
define ML-DSA and there are no published vectors for the combination, so this directory
builds them in three layers. Each layer is checked against something that this crate did
not write.

| Layer | Files | Where the values come from | Tested in |
|---|---|---|---|
| ML-DSA itself | `acvp/*.json` | NIST ACVP sample vectors | `src/cose/tests/ml_dsa_kat.rs` |
| COSE encoding | `rfc9964.json` | RFC 9964, Appendix A.2 | `src/cose/tests/ml_dsa_kat.rs` |
| mdoc | `mdoc/*.json` | This crate, with ACVP keys | `src/presentation/tests/ml_dsa_vectors.rs` |

Every value is a hex string. All tests need the `ml-dsa` feature:

```bash
cargo test --features ml-dsa --lib ml_dsa
```

## ML-DSA: `acvp/`

A subset of the NIST ACVP sample vectors for ML-DSA-44, ML-DSA-65 and ML-DSA-87. The
`selection` field of each file says which test cases it has, and `NOTICE.md` has the
notice of NIST.

- `keygen.json`: the seed ξ gives the public key `pk` and the expanded private key `sk`
  (`ML-DSA.KeyGen_internal`).
- `siggen.json`: `ML-DSA.Sign` of the external interface, pure (not HashML-DSA), with and
  without a context. A group is deterministic or hedged:
  - deterministic: `rnd` is 32 zero bytes, and the test case has no `rnd` field;
  - hedged: the test case gives the 32 bytes of `rnd`.

  ACVP gives the expanded private key here, not the seed.
- `sigver.json`: `ML-DSA.Verify` of the same interface, with valid signatures and with a
  modified message, commitment, `z` or hint.

COSE and X.509 use the empty context. The test cases with an empty context also go through
the types of `isomdl::cose::ml_dsa`, and the ones with a context must fail there.

## COSE: `rfc9964.json`

The three COSE examples of RFC 9964, which registers ML-DSA for COSE:

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| COSE algorithm (`alg`) | -48 | -49 | -50 |

A key is an Algorithm Key Pair: `kty` (1) is `AKP` (7), `alg` (3) is required, `pub` (-1)
is the public key and `priv` (-2) is the 32-byte seed ξ, never the expanded private key.

The tests check that the seed of an example gives its public key, that its `COSE_Key`
is read as that key, that its `kid` is the RFC 9679 thumbprint of the key as this crate
writes it, that its `COSE_Sign1` has the `Sig_structure` and the signature of the example
and verifies, and that signing again gives the same signature. The RFC does not say
whether to sign deterministically; its examples do.

## mdoc: `mdoc/`

One vector for each parameter set: an mDL where the IACA, the document signer and the
device all have ML-DSA keys. The four steps, and the fields of each:

1. **Keys.** `keys` has the seed and the public key of the IACA, of the document signer
   and of the device. They are the first three key generation test cases of `acvp/keygen.json`
   (`acvp_tc_id`), so NIST gives their public keys. `iaca_certificate`,
   `document_signer_certificate` and `crl` are DER; `device_cose_key` is the `COSE_Key`
   of the device, as it is in the MSO.
2. **Payload.** `mso` is the `MobileSecurityObjectBytes`, the payload of `issuerAuth`.
   `session_transcript` and `device_authentication` are the `SessionTranscript` and the
   `DeviceAuthenticationBytes`, the detached payload of the device signature.
3. **Signatures.** `issuer_auth` and `device_signature` each have the `protected` header,
   the `Sig_structure` that is signed (`to_be_signed`), the `signature` and the whole
   `COSE_Sign1`. Signing is pure ML-DSA with an empty context, deterministic (`rnd` is 32
   zero bytes), so the seed and `to_be_signed` give exactly `signature`.
4. **End to end.** `issuer_signed` and `device_response` are the `IssuerSigned` and the
   `DeviceResponse`. A reader that trusts `iaca_certificate` accepts `device_response` at
   `validation_time` and reads `disclosed`. `e_reader_key_private` is only for the API: it
   is not used for a device signature.

The tests do each step again from the seeds and compare the bytes, validate the response
as a reader, and check that the response is refused when a signature is changed.

### What these vectors do and do not show

- The keys are NIST's, and the signatures are checked by a second implementation:
  `check_with_openssl.py` verifies the certificate chain, the CRL and both COSE signatures
  with OpenSSL (they verify with OpenSSL 4.1.1).
- The CBOR and COSE around the signatures are written and read by this crate only. The
  COSE parts are the ones that the RFC 9964 examples test; the mdoc structures are the
  ones that this crate already uses for ECDSA.
- No other mdoc implementation has read these vectors, and no specification says that an
  mdoc with ML-DSA looks like this. They are a proposal that another implementation can
  check itself against, not a standard.
- Session encryption and MAC device authentication are not part of the vectors: they are
  ECDH on P-256, as in ISO/IEC 18013-5.

### Writing the vectors again

```bash
cargo test --features ml-dsa --lib ml_dsa_test::vectors::generate -- --ignored
```

This gives other vectors: the keys stay, but the salts of the data elements, the serial
numbers of the certificates and the ephemeral keys of the session are random.
