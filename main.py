
# import mldsa.apias api

import mldsa
import os
msg = b"Erfan"
# 1. Key Generation
seed = os.urandom(32)
api = mldsa.MLDSA()
pk, s = api.keygen()
# 2. Signing
sig = api.sign(s, msg)
# 3. Verification (returns True / False)
is_valid = api.verify(pk, msg, sig)
print(f"Signature valid: {is_valid}")



