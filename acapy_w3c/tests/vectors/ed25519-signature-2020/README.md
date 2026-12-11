Ed25519Signature2020 vectors (VC DI EdDSA, Appendix A). The spec publishes
none, so these come from an independent implementation:
@digitalbazaar/ed25519-signature-2020 4.0.1 with jsonld-signatures 11.6.0,
as locked by w3c/vc-di-ed25519signature2020-test-suite (commit 02d2cf2).
`reference.mjs` made them, signing with the spec's public test key
(../vc-di-eddsa/keyPair.json) and created 2023-02-24T23:36:38Z. The library
appends the ed25519-2020 context, as VC Data Integrity 2.4.2 Context
Injection says.

- unsigned-vc20.json: the VC DI EdDSA spec's unsigned.json (VCDM 2.0)
- unsigned-vc11.json: the test suite's VC 1.1 credential, issued by the key
- signed-*.json: the reference signatures
