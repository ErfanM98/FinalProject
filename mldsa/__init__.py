# mldsa/__init__.py

import secrets
try:
    from helpers import H, G
except ImportError:
    from .helpers import H, G
class MLDSA:
    # Universal FIPS 204 constants (same for all modes)
    Q = q = 8380417  # 2^23 - 2^13 + 1
    d = 13
    f = pow(256, -1, q)
    ZETA = 1753
    # Security modes
    ML_DSA_44 = 44
    ML_DSA_65 = 65
    ML_DSA_87 = 87
    # __slots__ for memory efficiency and speed
    __slots__ = (
        'mode', 'k', 'l', 'eta', 'TAU', 'beta',
        'lambd', 'gamma1', 'gamma2', 'omega', 'c_tilde_bytes'
    )
    def __init__(self, mode: int = ML_DSA_44) -> None:
        self.mode = mode

        if mode == self.ML_DSA_44:
            self.k, self.l, self.eta = 4, 4, 2
            self.TAU, self.beta = 39, 78
            self.lambd, self.omega = 128, 80
            self.gamma1, self.gamma2 = 1 << 17, (self.q - 1) // 88
            self.c_tilde_bytes = 32

        elif mode == self.ML_DSA_65:
            self.k, self.l, self.eta = 6, 5, 4
            self.TAU, self.beta = 49, 196
            self.lambd, self.omega = 192, 55
            self.gamma1, self.gamma2 = 1 << 19, (self.q - 1) // 32
            self.c_tilde_bytes = 48

        elif mode == self.ML_DSA_87:
            self.k, self.l, self.eta = 8, 7, 2
            self.TAU, self.beta = 60, 120
            self.lambd, self.omega = 256, 75
            self.gamma1, self.gamma2 = 1 << 19, (self.q - 1) // 32
            self.c_tilde_bytes = 64
        else:
            raise ValueError(f"Invalid ML-DSA mode: {mode}")

    # Algorithm 1
    def keygen(self) -> tuple[bytes, bytes]:
        # Generates 32 cryptographically secure random bytes (ξ ∈ B^32)
        xi = secrets.token_bytes(32)
        return self.keygen_internal(xi)

    # Algorithm 2
    def sign(self, sk: bytes, M: bytes, ctx: bytes | None = b"") -> bytes:
        if ctx is None:
            ctx = b""
        # # 1: if |ctx| > 255 then return ⊥
        assert len(ctx) < 256
        # 2: M' = IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) || ctx || M
        M_prime = self.integer_to_bytes(0, 1) + self.integer_to_bytes(len(ctx), 1) + ctx + M
        # rnd = secrets.token_bytes(32)
        rnd = bytes(32)
        return self.sign_internal(sk, M_prime, rnd)

    # Algorithm 3
    # Expected key and signature byte lengths from FIPS 204 (Table 2)
    # ML-DSA-44: pk_len = 1312, sig_len = 2420
    # ML-DSA-65: pk_len = 1952, sig_len = 3309
    # ML-DSA-87: pk_len = 2592, sig_len = 4627
    @property
    def EXPECTED_PK_LEN(self) -> int:
        return 32 + 32 * self.k * (23 - self.d)
    @property
    def EXPECTED_SIG_LEN(self) -> int:
        return (self.lambd // 4) + self.l * 32 * (1 + (self.gamma1 - 1).bit_length()) + self.omega + self.k

    def verify(self, pk: bytes, M: bytes, sig: bytes, ctx: bytes | None = b"") -> bool:
        # assert ctx and len(ctx) < 256
        # Section 3.6.2 Requirement: Length checks on pk and σ
        if len(pk) != self.EXPECTED_PK_LEN or len(sig) != self.EXPECTED_SIG_LEN:
            return False

        M_prime = self.integer_to_bytes(0, 1) + self.integer_to_bytes(len(ctx), 1) + ctx + M
        return self.verify_internal(pk, M_prime, sig)

    # Algorithm 11
    @staticmethod
    def integer_to_bytes(x: int, alpha: int) -> bytes:
        # xp = x
        # y = alpha*[0x00]
        # for i in range(alpha):
        #     y[i] = xp % 256
        #     xp = xp >> 8 # equivalent to xp = xp // 256
        # return bytes(bytearray(y))
        #
        # BUILT-IN Python method, which is standard:
        #
        ## Modulo 256^alpha to handle x >= 256^alpha as specified in FIPS 204
        return (x % (256 ** alpha)).to_bytes(alpha, byteorder='little')

    # Algorithm 9
    # Explanation in the report
    @staticmethod
    def integer_to_bits(x: int, alpha: int) -> list[int]:
        return [(x >> i) & 1 for i in range(alpha)]

    # Algorithm 10
    @staticmethod
    def bits_to_integer(y: list[int], alpha: int) -> int:
        return sum(bit << i for i, bit in enumerate(y[:alpha]))

    # Algorithm 12:
    @staticmethod
    def bits_to_bytes(y: list[int]) -> bytes:
        out = bytearray()
        # Process bits in chunks of 8
        for i in range(0, len(y), 8):
            chunk = y[i:i + 8]
            byte_val = sum(bit << j for j, bit in enumerate(chunk))
            out.append(byte_val)
        return bytes(out)

    # Algorithm 13
    @staticmethod
    def bytes_to_bits(z: bytes | bytearray) -> list[int]:
        y = []
        for b in z:
            for j in range(8):
                y.append((b >> j) & 1)
        return y

    # Algorithm 14
    @staticmethod
    def coeff_from_three_bytes(b0: int, b1: int, b2: int) -> int | None:
        # Line 1-4: Set the top bit (bit 7) of b2 to zero
        b2_prime = b2 & 0x7F  # Equivalent to: b2 - 128 if b2 > 127 else b2
        # Line 5: Combine into a 23-bit integer z in little-endian order
        z = (b2_prime << 16) | (b1 << 8) | b0
        # Line 6-8: Rejection sampling modulo q
        if z < MLDSA.q:
            return z
        return None  # Represents the blank symbol ⊥

    # Algorithm 15
    def coeff_from_half_byte(self, b: int) -> int | None:
        if self.eta == 2:
            if b < 15:
                # Rejection sampling from {-2, -1, 0, 1, 2}
                return 2 - (b % 5)
            return None
        elif self.eta == 4:
            if b < 9:
                # Rejection sampling from {-4, -3, -2, -1, 0, 1, 2, 3, 4}
                return 4 - b
            return None
        raise ValueError("eta must be either 2 or 4")

    # Algorithm 16
    # Helper:
    @staticmethod
    def bitlen(b: int) -> int:
        return b.bit_length()

    def simple_bit_pack(self, w: list[int], b: int) -> bytes:
        # c = bitlen(b)
        # z = []
        # for coeff in w:
        #     z.extend(integer_to_bits(coeff, c))
        # return bits_to_bytes(z)
        #
        # Faster method:
        return self.simple_bit_pack_fast(w, b)
    # Faster method:

    @staticmethod
    def simple_bit_pack_fast(w: list[int], b: int) -> bytes:
        c = b.bit_length()
        out = bytearray((len(w) * c + 7) // 8)
        acc = 0
        acc_bits = 0
        idx = 0
        for coeff in w:
            acc |= coeff << acc_bits
            acc_bits += c
            while acc_bits >= 8:
                out[idx] = acc & 0xFF
                acc >>= 8
                acc_bits -= 8
                idx += 1
        if acc_bits:
            out[idx] = acc & 0xFF
        return bytes(out)
    # Algorithm 17
    @staticmethod
    def bit_pack(w: list[int], a: int, b: int) -> bytes:
        c = (a + b).bit_length()
        out = bytearray((len(w) * c + 7) // 8)
        acc = 0
        acc_bits = 0
        idx = 0
        # Lines 2-4: Pack (b - w_i) into c bits for each coefficient
        for coeff in w:
            acc |= (b - coeff) << acc_bits
            acc_bits += c
            # Line 5: Convert the concatenated bit string into bytes
            while acc_bits >= 8:
                out[idx] = acc & 0xFF
                acc >>= 8
                acc_bits -= 8
                idx += 1
        if acc_bits:
            out[idx] = acc & 0xFF
        return bytes(out)

    # Algorithm 18
    @staticmethod
    def simple_bit_unpack(v: bytes, b: int) -> list[int]:
        # 1: c = bitlen(b)
        c = b.bit_length()
        # 2: z = BytesToBits(v)
        z = MLDSA.bytes_to_bits(v)
        # Pre-allocate polynomial w of degree 255 (256 coefficients)
        w = [0] * 256
        # 3: for i from 0 to 255 do
        for i in range(256):
            # 4: w_i = BitsToInteger((z[ic], z[ic + 1], ..., z[ic + c - 1]), c)
            w[i] = MLDSA.bits_to_integer(z[i * c: i * c + c], c)
        # 5: end for
        # 6: return w
        return w

    # Algorithm 19
    @staticmethod
    def bit_unpack(v: bytes, a: int, b: int) -> list[int]:
        # 1: c = bitlen(a + b)
        c = (a + b).bit_length()
        # 2: z = BytesToBits(v)
        z = MLDSA.bytes_to_bits(v)
        # Pre-allocate polynomial w of degree 255 (256 coefficients)
        w = [0] * 256
        # 3: for i from 0 to 255 do
        for i in range(256):
            # 4: w_i = b - BitsToInteger((z[ic], z[ic + 1], ..., z[ic + c - 1]), c)
            w[i] = b - MLDSA.bits_to_integer(z[i * c: i * c + c], c)
        # 5: end for
        # 6: return w
        return w

    # Algorithm 20
    def hint_bit_pack(self, h: list[list[int]]) -> bytes:
        # 1: y ∈ B^(ω+k) = 0^(ω+k)
        y = bytearray(self.omega + self.k)
        # 2: Index = 0
        index = 0
        # 3: for i from 0 to k - 1 do
        for i in range(self.k):
            # 4: for j from 0 to 255 do
            for j in range(256):
                # 5: if h[i]_j ≠ 0 then
                if h[i][j] != 0:
                    # 6: y[Index] = j
                    y[index] = j
                    # 7: Index = Index + 1
                    index = index + 1

            # 10: y[ω + i] = Index
            y[self.omega + i] = index

        return bytes(y)

    # Algorithm 21
    def hint_bit_unpack(self, y: bytes) -> list[list[int]] | None:
        # 1: h ∈ (R_2)^k = 0^k
        h = [[0] * 256 for _ in range(self.k)]
        # 2: Index = 0
        index = 0
        # 3: for i from 0 to k - 1 do
        for i in range(self.k):
            # 4: if y[ω + i] < Index or y[ω + i] > ω then return ⊥
            if y[self.omega + i] < index or y[self.omega + i] > self.omega:
                return None
            # 6: First = Index
            first = index
            # 7: while Index < y[ω + i] do
            while index < y[self.omega + i]:
                # 8: if Index > First then
                if index > first:
                    # 9: if y[Index - 1] ≥ y[Index] then return ⊥
                    if y[index - 1] >= y[index]:
                        return None
                    # 10: end if
                # 11: end if
                # 12: h[i]_{y[Index]} = 1
                h[i][y[index]] = 1

                # 13: Index = Index + 1
                index = index + 1
            # 14: end while
        # 15: end for
        # 16: for i from Index to ω - 1 do
        for i in range(index, self.omega):
            # 17: if y[i] ≠ 0 then return ⊥
            if y[i] != 0:
                return None
        # 20: return h
        return h

    # Algorithm 22
    def pk_encode(self, rho: bytes, t1: list[list[int]]) -> bytes:
        # In ML-DSA: bitlen(q - 1) = 23, d = 13 -> 23 - 13 = 10 bits per coefficient
        # The upper bound b for SimpleBitPack is 2^(23 - d) - 1 = 1023
        bound = (1 << 10) - 1
        # 1: pk = ρ
        pk = bytearray(rho)
        # 2: for i from 0 to k - 1 do
        for i in range(self.k):
            # 3: pk = pk || SimpleBitPack(t1[i], 2^(bitlen(q-1)-d) - 1)
            pk.extend(self.simple_bit_pack(t1[i], bound))

        return bytes(pk)

    # Algorithm 23
    def pk_decode(self, pk: bytes) -> tuple[bytes, list[list[int]]]:
        bound = (1 << 10) - 1
        # 1: ρ = pk[0 : 32]
        rho = pk[0:32]
        # 2: z = pk[32 : 32 + 32 · k · (bitlen(q - 1) - d)]
        # Each packed polynomial takes 32 * 10 = 320 bytes
        z = pk[32 : 32 + 32 * self.k * 10]

        # Pre-allocate polynomial vector t1 of length k
        t1 = [[0] * 256 for _ in range(self.k)]

        # 3: for i from 0 to k - 1 do
        for i in range(self.k):
            # 4: t1[i] = SimpleBitUnpack(z[32·i·(bitlen(q-1)-d) : 32·(i+1)·(bitlen(q-1)-d)], 2^(bitlen(q-1)-d) - 1)
            start = 32 * i * 10
            end = 32 * (i + 1) * 10
            t1[i] = self.simple_bit_unpack(z[start:end], bound)

        # 6: return (ρ, t1)
        return rho, t1

    # Algorithm 24
    """
        Encodes an ML-DSA private key into a byte string (or `bytes` object in Python)
    """
    def sk_encode(self, rho: bytes, K: bytes, tr: bytes, s1: list[list[int]], s2: list[list[int]], t0: list[list[int]],
    ) -> bytes:

        # 1: sk = ρ || K || tr
        sk = bytearray(rho + K + tr)
        # 2: for i from 0 to l - 1 do
        for i in range(self.l):
            # 3: sk = sk || BitPack(s1[i], η, η)
            sk.extend(self.bit_pack(s1[i], self.eta, self.eta))

        # 5: for i from 0 to k - 1 do
        for i in range(self.k):
            # 6: sk = sk || BitPack(s2[i], η, η)
            sk.extend(self.bit_pack(s2[i], self.eta, self.eta))

        # 8: for i from 0 to k - 1 do
        a_t0 = (1 << (self.d - 1)) - 1  # 2^(d-1) - 1
        b_t0 = 1 << (self.d - 1)        # 2^(d-1)
        for i in range(self.k):
            # 9: sk = sk || BitPack(t0[i], 2^(d-1) - 1, 2^(d-1))
            sk.extend(self.bit_pack(t0[i], a_t0, b_t0))
        # 11: return sk
        return bytes(sk)

    # Algorithm 25
    def sk_decode(self, sk: bytes,) -> tuple[bytes, bytes, bytes, list[list[int]], list[list[int]], list[list[int]]]:
        # 1: Unpack segments from byte string sk
        # ρ (32 bytes), K (32 bytes), tr (64 bytes)
        rho = sk[0:32]
        K = sk[32:64]
        tr = sk[64:128]
        offset = 128 # helper variable to calculate the (sub)arrays of y and z
        # Each polynomial in s1 and s2 requires 32 * bitlen(2 * eta) bytes
        poly_s_len = 32 * (2 * self.eta).bit_length()
        # Pre-allocate s1 (l polynomials)
        s1 = [[0] * 256 for _ in range(self.l)]
        # 2: for i from 0 to l - 1 do
        for i in range(self.l):
            y_i = sk[offset: offset + poly_s_len]
            # 3: s1[i] = BitUnpack(y_i, η, η)
            s1[i] = self.bit_unpack(y_i, self.eta, self.eta)
            offset += poly_s_len
        # 4: end for
        # Pre-allocate s2 (k polynomials)
        s2 = [[0] * 256 for _ in range(self.k)]
        # 5: for i from 0 to k - 1 do
        for i in range(self.k):
            z_i = sk[offset: offset + poly_s_len]
            # 6: s2[i] = BitUnpack(z_i, η, η)
            s2[i] = self.bit_unpack(z_i, self.eta, self.eta)
            offset += poly_s_len
        # 7: end for
        # Each polynomial in t0 requires 32 * d bytes
        poly_t0_len = 32 * self.d
        a_t0 = (1 << (self.d - 1)) - 1  # 2^(d-1) - 1
        b_t0 = 1 << (self.d - 1)  # 2^(d-1)

        # Pre-allocate t0 (k polynomials)
        t0 = [[0] * 256 for _ in range(self.k)]
        # 8: for i from 0 to k - 1 do
        for i in range(self.k):
            w_i = sk[offset: offset + poly_t0_len]
            # 9: t0[i] = BitUnpack(w_i, 2^(d-1) - 1, 2^(d-1))
            t0[i] = self.bit_unpack(w_i, a_t0, b_t0)
            offset += poly_t0_len
        # 11: return (ρ, K, tr, s1, s2, t0)
        return rho, K, tr, s1, s2, t0
    # Algorithm 26
    def sig_encode(self, c_tilde: bytes, z: list[list[int]], _h: list[list[int]]) -> bytes:
        # 1: σ = c̃
        sigma = bytearray(c_tilde)
        # 2: for i from 0 to l - 1 do
        for i in range(self.l):
            # 3: σ = σ || BitPack(z[i], γ₁ - 1, γ₁)
            sigma.extend(self.bit_pack(z[i], self.gamma1 - 1, self.gamma1))
        # 4: end for
        sigma.extend(self.hint_bit_pack(_h)) # 5: σ = σ || HintBitPack(h)
        return bytes(sigma) # 6: return σ

    # Algorithm 27
    def sig_decode(self, sigma: bytes) -> tuple[bytes, list[list[int]], list[list[int]] | None]:
        # 1: Unpack (c̃, x_0, ..., x_{l-1}, y) from σ
        c_tilde_len = self.lambd // 4  # λ / 4 bytes (32 bytes for ML-DSA-44)
        c_tilde = sigma[:c_tilde_len]
        # Each packed polynomial in z occupies 32 * (1 + bitlen(γ₁ - 1)) bytes
        poly_z_len = 32 * (1 + (self.gamma1 - 1).bit_length())
        offset = c_tilde_len
        z = [[0] * 256 for _ in range(self.l)]
        # 2: for i from 0 to l - 1 do
        for i in range(self.l):
            x_i = sigma[offset : offset + poly_z_len]
            # 3: z[i] = BitUnpack(x_i, γ₁ - 1, γ₁)
            z[i] = self.bit_unpack(x_i, self.gamma1 - 1, self.gamma1)
            offset += poly_z_len
        # 4: end for
        # y corresponds to the remaining ω + k bytes
        y = sigma[offset : offset + self.omega + self.k]
        # 5: h = HintBitUnpack(y)
        h = self.hint_bit_unpack(y)
        # 6: return (c̃, z, h)
        return c_tilde, z, h

    # Algorithm 28
    def w1_encode(self, w1: list[list[int]]) -> bytes:
        # Upper bound for coefficients in w₁: (q - 1) / (2γ₂) - 1
        bound = (self.q - 1) // (2 * self.gamma2) - 1
        # 1: w̃₁ = ()
        w1_tilde = bytearray()
        # 2: for i from 0 to k - 1 do
        for i in range(self.k):
            # 3: w̃₁ = w̃₁ || SimpleBitPack(w₁[i], (q - 1)/(2γ₂) - 1)
            w1_tilde.extend(self.simple_bit_pack(w1[i], bound))
        # 4: end for
        return bytes(w1_tilde) # 5: return w̃₁

    # Algorithm 29
    def sample_in_ball(self, rho: bytes) -> list[int]:
        c = [0] * 256
        # Lines 2-3
        ctx = H.Init()
        ctx = H.Absorb(ctx, rho)
        ctx, s = H.Squeeze(ctx, 8) # Line 4: Squeeze 8 bytes
        h = self.bytes_to_bits(s) # Line 5: Convert 8 bytes (64 bits) to bit array
        # Lines 6-13
        for i in range(256 - self.TAU, 256):
            # Line 7: Squeeze 1 byte
            ctx, j_raw = H.Squeeze(ctx, 1)
            j = j_raw[0]  # Convert single byte to integer in [0, 255]
            # Lines 8-10: Rejection sampling in {0, ..., i}
            while j > i:
                ctx, j_raw = H.Squeeze(ctx, 1)
                j = j_raw[0]

            # Lines 11-12
            c[i] = c[j]
            c[j] = 1 if h[i + self.TAU - 256] == 0 else -1
        return c

    # Algorithm 30
    @staticmethod
    def rej_ntt_poly(rho: bytes) -> list[int]:
        # Line 1: j = 0
        j = 0
        a_hat = [0] * 256
        q = MLDSA.q
        # Line 2: ctx = G.Init()
        ctx = G.Init()
        # Line 3: ctx = G.Absorb(ctx, ρ)
        ctx = G.Absorb(ctx, rho)
        chunk = 840  # Multiple of 3; covers ~256 accepted samples in 1 squeeze
        # Line 4: while j < 256 do
        while j < 256:
            # Line 5: (ctx, s) = G.Squeeze(ctx, 3) (batched in chunks)
            ctx, buf = G.Squeeze(ctx, chunk)
            for i in range(0, len(buf), 3):
                # Line 6: a_hat[j] = CoeffFromThreeBytes(s[0], s[1], s[2])
                z = ((buf[i + 2] & 0x7F) << 16) | (buf[i + 1] << 8) | buf[i]
                # Line 7-9: if a_hat[j] ≠ ⊥ then j = j + 1
                if z < q:
                    a_hat[j] = z
                    j += 1
                    if j == 256:
                        return a_hat  # Line 11: return a_hat
            chunk = 168
        # Line 10: end while
        return a_hat  # Line 11: return a_hat

    # Algorithm 31
    def rej_bounded_poly(self, rho: bytes) -> list[int]:
        eta = self.eta
        if eta not in (2, 4):
            raise ValueError("eta must be either 2 or 4")
        # 1: j = 0
        j = 0
        a = [0] * 256
        # 2: ctx = H.Init()
        ctx = H.Init()
        # 3: ctx = H.Absorb(ctx, ρ)
        ctx = H.Absorb(ctx, rho)
        chunk = 272
        # 4: while j < 256 do
        while j < 256:
            # 5: z = H.Squeeze(ctx, 1) (batched in chunks)
            ctx, buf = H.Squeeze(ctx, chunk)
            if eta == 2:
                for z in buf:
                    # 6: z0 = CoeffFromHalfByte(z mod 16)
                    b0 = z & 0x0F
                    # 8: if z0 ≠ ⊥ then
                    if b0 < 15:
                        # 9: a_j = z0
                        a[j] = 2 - (b0 % 5)
                        # 10: j = j + 1
                        j += 1
                        if j == 256:
                            return a  # 17: return a
                    # 11: end if
                    # 7: z1 = CoeffFromHalfByte(⌊z / 16⌋)
                    b1 = z >> 4
                    # 12: if z1 ≠ ⊥ and j < 256 then
                    if b1 < 15:
                        # 13: a_j = z1
                        a[j] = 2 - (b1 % 5)
                        # 14: j = j + 1
                        j += 1
                        if j == 256:
                            return a  # 17: return a
            else:
                for z in buf:
                    # 6: z0 = CoeffFromHalfByte(z mod 16)
                    b0 = z & 0x0F
                    # 8: if z0 ≠ ⊥ then
                    if b0 < 9:
                        # 9: a_j = z0
                        a[j] = 4 - b0
                        # 10: j = j + 1
                        j += 1
                        if j == 256:
                            return a  # 17: return a
                    # 11: end if
                    # 7: z1 = CoeffFromHalfByte(⌊z / 16⌋)
                    b1 = z >> 4
                    # 12: if z1 ≠ ⊥ and j < 256 then
                    if b1 < 9:
                        # 13: a_j = z1
                        a[j] = 4 - b1
                        # 14: j = j + 1
                        j += 1
                        if j == 256:
                            return a  # 17: return a
            chunk = 136
        # 17: return a
        return a

    # Algorithm 32
    def expand_a(self, rho: bytes) -> list[list[list[int]]]:
        # Pre-allocate k x l matrix
        A_hat = [[[0] * 256 for _ in range(self.l)] for _ in range(self.k)]
        for r in range(self.k):
            for s in range(self.l):
                rho_prime = rho + self.integer_to_bytes(s, 1) + self.integer_to_bytes(r, 1)
                A_hat[r][s] = self.rej_ntt_poly(rho_prime)
        return A_hat
    # Algorithm 33
    def expand_s(self, rho: bytes) -> tuple[list[list[int]], list[list[int]]]:
        # Pre-allocate vectors
        s1 = [[0] * 256 for _ in range(self.l)]
        s2 = [[0] * 256 for _ in range(self.k)]
        # 1: for r from 0 to l - 1 do
        for r in range(self.l):
            # 2: s1[r] = RejBoundedPoly(ρ || IntegerToBytes(r, 2))
            seed_r = rho + self.integer_to_bytes(r, 2)
            s1[r] = self.rej_bounded_poly(seed_r)
        # 4: for r from 0 to k - 1 do
        for r in range(self.k):
            # 5: s2[r] = RejBoundedPoly(ρ || IntegerToBytes(r + l, 2))
            seed_r_plus_l = rho + self.integer_to_bytes(r + self.l, 2)
            s2[r] = self.rej_bounded_poly(seed_r_plus_l)
        # 6: end for
        # 7: return (s1, s2)
        return s1, s2

    # Algorithm 34
    def expand_mask(self, rho: bytes, mu: int) -> list[list[int]]:
        # 1: c = 1 + bitlen(γ₁ - 1)
        c = 1 + (self.gamma1 - 1).bit_length()
        # Pre-allocate vector y
        y = [[0] * 256 for _ in range(self.l)]
        # 2: for r from 0 to l - 1 do
        for r in range(self.l):
            # 3: ρ' = ρ || IntegerToBytes(μ + r, 2)
            rho_prime = rho + self.integer_to_bytes(mu + r, 2)
            # 4: v = H(ρ', 32c)
            v = H(rho_prime, 32 * c)
            # 5: y[r] = BitUnpack(v, γ₁ - 1, γ₁)
            y[r] = self.bit_unpack(v, self.gamma1 - 1, self.gamma1)
        # 7: return y
        return y

    # Algorithm 35
    @staticmethod
    def power2round(r: int) -> tuple[int, int]:
        # Line 1: r^+ = r mod q
        r_plus = r % MLDSA.q
        # Line 2: r_0 = r^+ mod^± (2^d)
        r0 = r_plus % (1 << MLDSA.d)
        if r0 > (1 << (MLDSA.d - 1)):
            r0 -= (1 << MLDSA.d)
        # Line 3: r1 = (r^+ - r0) / 2^d
        r1 = (r_plus - r0) >> MLDSA.d

        return r1, r0

    @staticmethod
    def power2round_vector(t: list[list[int]]) -> tuple[list[list[int]], list[list[int]]]:
        """
        Applies Power2Round componentwise across a vector of k polynomials.
        """
        t1 = [[0] * 256 for _ in range(len(t))]
        t0 = [[0] * 256 for _ in range(len(t))]

        for i in range(len(t)):
            for j in range(256):
                t1[i][j], t0[i][j] = MLDSA.power2round(t[i][j])

        return t1, t0

    # Algorithm 36
    def decompose(self, r: int) -> tuple[int, int]:
        # 1: r^+ = r mod q
        r_plus = r % self.q
        # 2: r_0 = r^+ mod^± (2γ₂)
        alpha = 2 * self.gamma2
        r0 = r_plus % alpha
        if r0 > self.gamma2:
            r0 -= alpha
        # 3: if r^+ - r_0 = q - 1 then
        if r_plus - r0 == self.q - 1:
            # 4: r_1 = 0
            r1 = 0
            # 5: r_0 = r_0 - 1
            r0 = r0 - 1
        # 6: else
        else:
            # r_1 = (r^+ - r_0) / (2γ₂)
            r1 = (r_plus - r0) // alpha
        # 8: return (r1, r0)
        return r1, r0

    # Algorithm 37
    def high_bits(self, r: int) -> int:
        return self.decompose(r)[0]

    def high_bits_vector(self, v: list[list[int]]) -> list[list[int]]:
        return [[self.high_bits(c) for c in poly] for poly in v]

    # Algorithm 38
    def low_bits(self, r: int) -> int:
        # 1: (r1, r0) = Decompose(r)
        # 2: return r0
        return self.decompose(r)[1]

    def low_bits_vector(self, v: list[list[int]]) -> list[list[int]]:
        """Applies LowBits componentwise to a polynomial vector."""
        return [[self.low_bits(coeff) for coeff in poly] for poly in v]

    # Algorithm 39
    def make_hint(self, z: int, r: int) -> int:
        r1 = self.high_bits(r) # 1: r1 = HighBits(r)
        v1 = self.high_bits((r + z) % self.q) # 2: v1 = HighBits(r + z mod q)
        return 1 if r1 != v1 else 0

    def make_hint_vector(self, z: list[list[int]], r: list[list[int]]) -> list[list[int]]:
        k_dim = len(z)
        h = [[0] * 256 for _ in range(k_dim)]
        for i in range(k_dim):
            for j in range(256):
                h[i][j] = self.make_hint(z[i][j], r[i][j])
        return h

    # Algorithm 40
    def use_hint(self, h: int, r: int) -> int:
        # 1: m = (q - 1) / (2γ₂)
        m = (self.q - 1) // (2 * self.gamma2)
        # 2: (r1, r0) = Decompose(r)
        r1, r0 = self.decompose(r)
        # 3-5: if h = 1 and r0 > 0 then return (r1 + 1) mod m
        if h == 1 and r0 > 0:
            return (r1 + 1) % m
        # 6-8: if h = 1 and r0 ≤ 0 then return (r1 - 1) mod m
        if h == 1 and r0 <= 0:
            return (r1 - 1) % m
        return r1 # 9: return r1
    def use_hint_vector(self, h: list[list[int]], r: list[list[int]]) -> list[list[int]]:
        """Applies UseHint componentwise across vectors h and r."""
        return [[self.use_hint(h[i][j], r[i][j]) for j in range(256)] for i in range(len(h))]
    # Algorithm 43
    @staticmethod
    def bit_rev8(m: int) -> int:
        assert 0 <= m < 256
        b = MLDSA.integer_to_bits(m, 8)
        b_rev = 8 * [0]
        for i in range(8):
            b_rev[i] = b[7 - i]
        r = MLDSA.bits_to_integer(b_rev, 8)
        return r
    # Algorithm 41
    # Precompute zetas[0..255]
    ZETAS: list[int] = []

    def ntt(self, w: list[int]) -> list[int]:
        assert len(w) == 256
        """Algorithm 41: NTT(w)"""
        w_hat = w[:] # lines 1-3
        _m = 0
        _len = 128
        while _len >= 1:
            start = 0
            while start < 256:
                _m += 1
                z = self.ZETAS[_m]
                for j in range(start, start + _len):
                    t = (z * w_hat[j + _len]) % self.q
                    w_hat[j + _len] = (w_hat[j] - t) % self.q
                    w_hat[j] = (w_hat[j] + t) % self.q
                start += 2 * _len
            _len //= 2 # line 18

        return w_hat
    # Algorithm 42
    def ntt_inv(self, w_hat: list[int]) -> list[int]:
        assert len(w_hat) == 256
        w = w_hat[:] # lines 1-3
        _m = 256
        _len = 1

        while _len < 256:
            start = 0
            while start < 256:
                _m -= 1
                z = -self.ZETAS[_m]
                for j in range(start, start + _len):
                    t = w[j]
                    w[j] = (t + w[j + _len]) % self.q
                    w[j + _len] = (t - w[j + _len]) % self.q
                    w[j + _len] = (z * w[j + _len]) % self.q
                # end for line 16
                start += 2 * _len

            _len *= 2 # line 19
        # line 21: f is calculated above (before the function declaration)
        w = [(self.f * x) % self.q for x in w]
        return w

    # Algorithm 44
    @staticmethod
    def add_ntt(a_hat: list[int], b_hat: list[int]) -> list[int]:
        assert len(a_hat) == len(b_hat) == 256
        return [(a_hat[i] + b_hat[i]) % MLDSA.q for i in range(256)]

    # Algorithm 45
    @staticmethod
    def multiply_ntt(a_hat: list[int], b_hat: list[int]) -> list[int]:
        # 1-3: ĉ[i] = â[i] · b̂[i] (in Z_q)
        return [(a_hat[i] * b_hat[i]) % MLDSA.q for i in range(256)]

    # Algorithm 46
    @staticmethod
    def add_vector_ntt(v_hat: list[list[int]], w_hat: list[list[int]]) -> list[list[int]]:
        # 1-3: û[i] = AddNTT(v̂[i], ŵ[i])
        return [MLDSA.add_ntt(v_hat[i], w_hat[i]) for i in range(len(v_hat))]

    # Algorithm 47
    @staticmethod
    def scalar_vector_ntt(c_hat: list[int], v_hat: list[list[int]]) -> list[list[int]]:
        # 1-3: ŵ[i] = MultiplyNTT(ĉ, v̂[i])
        return [MLDSA.multiply_ntt(c_hat, v_hat[i]) for i in range(len(v_hat))]

    # Algorithm 48
    def matrix_vector_ntt(self, M_hat: list[list[list[int]]], v_hat: list[list[int]]) -> list[list[int]]:
        # 1: ŵ = 0^k
        w_hat = [[0] * 256 for _ in range(self.k)]
        # 2: for i from 0 to k - 1 do
        for i in range(self.k):
            for j in range(self.l): # 3: for j from 0 to l - 1 do
                # 4: ŵ[i] = AddNTT(ŵ[i], MultiplyNTT(M̂[i, j], v̂[j]))
                prod = self.multiply_ntt(M_hat[i][j], v_hat[j])
                w_hat[i] = self.add_ntt(w_hat[i], prod)
        return w_hat # 7: return ŵ

    # Algorithm 6
    def keygen_internal(self, xi: bytes) -> tuple[bytes, bytes]:
        expansion = H(xi + self.integer_to_bytes(self.k, 1) + self.integer_to_bytes(self.l, 1), 128)
        rho = expansion[:32]
        rho_prime = expansion[32:96]
        K = expansion[-32:]

        A_hat = self.expand_a(rho)
        s1, s2 = self.expand_s(rho_prime) # line 4
        # Line 5: t = NTT^-1(Â ∘ NTT(s1)) + s2
        s1_hat = [self.ntt(poly) for poly in s1]
        As1_hat = self.matrix_vector_ntt(A_hat, s1_hat) # (Â ∘ NTT(s1))
        As1 = [self.ntt_inv(poly) for poly in As1_hat]
        t = [[(As1[i][j] + s2[i][j]) % self.q for j in range(256)] for i in range(self.k)]
        # Line 6: (t1, t0) = Power2Round(t)
        t1 = [[0] * 256 for _ in range(self.k)]
        t0 = [[0] * 256 for _ in range(self.k)]
        for i in range(self.k):
            for j in range(256):
                t1[i][j], t0[i][j] = self.power2round(t[i][j])

        # line 8
        pk = self.pk_encode(rho, t1)
        # line 9
        tr = H(pk, 64)
        # line 10
        sk = self.sk_encode(rho, K, tr, s1, s2, t0)
        return pk, sk

    # Algorithm 7
    @staticmethod
    def mod_pm(x: int, m: int = 8380417) -> int:
        """Centered reduction: returns value in (-ceil(m/2), floor(m/2)]."""
        r = x % m
        return r - m if r > (m // 2) else r
    @classmethod
    def vector_norm_inf(cls, v: list[list[int]]) -> int:
        """Computes ||v||_∞ across all polynomials and coefficients."""
        return max(abs(cls.mod_pm(coeff, cls.q)) for poly in v for coeff in poly)

    def sign_internal(self, sk: bytes, M_prime: bytes, rnd: bytes) -> bytes:
        # line 1
        rho, K, tr, s1, s2, t0 = self.sk_decode(sk)
        s1_hat = [self.ntt(poly) for poly in s1]
        s2_hat = [self.ntt(poly) for poly in s2]
        t0_hat = [self.ntt(poly) for poly in t0] # line 4

        A_hat = self.expand_a(rho) # line 5
        # Line 6
        mu = H(tr + M_prime, 64)
        # Line 7: ρ'
        rho_prime = H(K + rnd + mu, 64)
        # Line 8:
        kappa = 0
        # Line 9–10: while (z, h) = ⊥ do ...
        __h = None
        while True:
            y = self.expand_mask(rho_prime, kappa) # line 11
            # Line 12: w = NTT^-1(Â ∘ NTT(y))
            y_hat = [self.ntt(poly) for poly in y]
            Ay_hat = self.matrix_vector_ntt(A_hat, y_hat)
            w = [self.ntt_inv(poly) for poly in Ay_hat]
            # Line 13: w1 = HighBits(w)
            w1 = self.high_bits_vector(w)
            # Line 15: c̃ = H(μ || w1Encode(w1), λ / 4)
            c_tilde = H(mu + self.w1_encode(w1), self.lambd // 4)
            # Line 16: c ∈ R_q = SampleInBall(c̃)
            c = self.sample_in_ball(c_tilde)
            # Line 17: ĉ = NTT(c)
            c_hat = self.ntt(c)
            # Line 18: <<cs1>> = NTT^-1(ĉ ∘ ŝ1)
            cs1_hat = self.scalar_vector_ntt(c_hat, s1_hat)
            cs1 = [self.ntt_inv(poly) for poly in cs1_hat]
            # Line 19: <<cs2>> = NTT^-1(ĉ ∘ ŝ2)
            cs2_hat = self.scalar_vector_ntt(c_hat, s2_hat)
            cs2 = [self.ntt_inv(poly) for poly in cs2_hat]
            # Line 20: z = y + <<cs1>>
            z = [[(y[i][j] + cs1[i][j]) % self.q for j in range(256)] for i in range(self.l)]
            # Line 21: r0 = LowBits(w - <<cs2>>)
            w_minus_cs2 = [[(w[i][j] - cs2[i][j]) % self.q for j in range(256)] for i in range(self.k)]
            r0 = self.low_bits_vector(w_minus_cs2)
            # Line 23: if ||z||_∞ ≥ γ1 - β or ||r0||_∞ ≥ γ2 - β then (z, h) = ⊥
            if self.vector_norm_inf(z) >= self.gamma1 - self.beta or self.vector_norm_inf(r0) >= self.gamma2 - self.beta:
                kappa += self.l
                continue

            # Line 25: <<ct0>> = NTT^-1(ĉ ∘ t̂0)
            ct0_hat = self.scalar_vector_ntt(c_hat, t0_hat)
            ct0 = [self.ntt_inv(poly) for poly in ct0_hat]
            # Line 26: h = MakeHint(-<<ct0>>, w - <<cs2>> + <<ct0>>)
            minus_ct0 = [[(-ct0[i][j]) % self.q for j in range(256)] for i in range(self.k)]
            w_cs2_ct0 = [[(w_minus_cs2[i][j] + ct0[i][j]) % self.q for j in range(256)] for i in range(self.k)]
            __h = self.make_hint_vector(minus_ct0, w_cs2_ct0)
            # Line 28: Check ||<<ct0>>||_∞ ≥ γ2 or number of 1's in h > ω
            ones_in_h = sum(sum(poly) for poly in __h)
            if self.vector_norm_inf(ct0) >= self.gamma2 or ones_in_h > self.omega:
                kappa += self.l
                continue
            # If both checks passed, exit the rejection loop
            break
        # Line 33: σ = sigEncode(c̃, z mod^± q, h)
        z_centered = [[self.mod_pm(coeff, self.q) for coeff in poly] for poly in z]
        assert __h is not None # to solve the python warning
        sigma = self.sig_encode(c_tilde, z_centered, __h)
        return sigma

    # Algorithm 8
    def verify_internal(self, pk: bytes, M_prime: bytes, sig: bytes) -> bool:
        rho, t1 = self.pk_decode(pk)
        c_tilde, z, h = self.sig_decode(sig)
        if h is None:
            return False
        # line 5:
        A_hat = self.expand_a(rho)
        tr = H(pk, 64) # line 6
        mu = H(tr + M_prime, 64) # line 7
        c = self.sample_in_ball(c_tilde) # line 8
        z_hat = [self.ntt(poly) for poly in z]
        Az_hat = self.matrix_vector_ntt(A_hat, z_hat)
        # 2. NTT(c) ∘ NTT(t1 · 2^d)
        c_hat = self.ntt(c)
        t1_shifted = [[(coeff << self.d) % self.q for coeff in poly] for poly in t1]
        t1_shifted_hat = [self.ntt(poly) for poly in t1_shifted]
        ct1_hat = self.scalar_vector_ntt(c_hat, t1_shifted_hat)
        # 3. NTT^-1(...)
        diff_hat = [[(Az_hat[i][j] - ct1_hat[i][j]) % self.q for j in range(256)] for i in range(self.k)]
        w_prime_approx = [self.ntt_inv(poly) for poly in diff_hat]
        # --- Line 10: w'1 = UseHint(h, w'_Approx) ---
        w1_prime = [[self.use_hint(h[i][j], w_prime_approx[i][j]) for j in range(256)] for i in range(self.k)]
        # --- Lines 12-13: Final checks ---
        c_tilde_prime = H(mu + self.w1_encode(w1_prime), self.lambd // 4)
        return self.vector_norm_inf(z) < (self.gamma1 - self.beta) and c_tilde == c_tilde_prime
# Precompute zetas[0..255]
MLDSA.ZETAS = [0] + [pow(MLDSA.ZETA, MLDSA.bit_rev8(m), MLDSA.q) for m in range(1, 256)]
