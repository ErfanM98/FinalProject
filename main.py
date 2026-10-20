
# import mldsa.api as api

import mldsa
import os


msg = b"hello"

# 1. Key Generation
seed = os.urandom(32)

pk, s = api.keygen(seed)

# 2. Signing
sig = api.sign(s, msg)

# 3. Verification (returns True / False)
is_valid = api.verify(pk, msg, sig)
print(f"Signature valid: {is_valid}")