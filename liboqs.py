import oqs
from mldsa import MLDSA

MSG = b"hello world"
MODES = [MLDSA.ML_DSA_44, MLDSA.ML_DSA_65, MLDSA.ML_DSA_87]
print("Comparing liboqs signatures with a sample `hello world` string as payload.`")
for mode in MODES:
    ALG = "ML-DSA-" + str(mode)
    mldsa = MLDSA(mode)
    pk, sk = mldsa.keygen()
    sig = mldsa.sign(sk, MSG)
    with oqs.Signature(ALG) as verifier:
        # 1. Exact byte lengths must match FIPS 204
        assert len(pk) == verifier.details["length_public_key"], f"Bad pk len: {len(pk)}"
        assert len(sig) == verifier.details["length_signature"], f"Bad sig len: {len(sig)}"

        # 2. Positive check: liboqs verifies my signature
        assert verifier.verify(MSG, sig, pk) is True, "liboqs rejected valid signature"

        # 3. Negative check: tampered message must fail
        assert verifier.verify(MSG + b"Hello world", sig, pk) is False, "liboqs accepted tampered message"

        # 4. Reverse check: my Verify accepts liboqs's signature
        oqs_pk = verifier.generate_keypair()
        oqs_sig = verifier.sign(MSG)
        assert mldsa.verify(oqs_pk, MSG, oqs_sig) is True, "Own Verify rejected liboqs signature"
        print("Interoperability passed in both directions for", ALG, ".")


