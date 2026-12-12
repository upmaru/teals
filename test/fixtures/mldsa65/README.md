# ML-DSA-65 verification vectors

From [C2SP/Wycheproof](https://github.com/C2SP/wycheproof/blob/main/testvectors_v1/mldsa_65_verify_test.json)
(Apache-2.0, source github/gendx 0.1). SHA-256 of the input JSON was
`1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034`.

Hex-decode the first group's `publicKey` into `public.bin` and each signature
field `sig` into `tc<tcId>.sig`. Both messages are the ASCII bytes of
`Hello world`. Case 2 uses an empty context. Case 3 uses `Context`, so it
must fail under Teals' empty context.

Run `mise exec -- mix test test/teals/ml_dsa_65_test.exs --trace` to check the
vectors and independently verify fresh signatures using the pinned Node.js
runtime's OpenSSL implementation. Only public data goes to the verifier.
