import hashlib

class _Shake256Context:
    """Internal context holding the SHAKE-256 state and squeeze offset."""
    def __init__(self):
        self.hasher = hashlib.shake_256()
        self.offset = 0


class H_Function:
    """
    Namespace for H (SHAKE256) per FIPS 204 Section 3.7.
    Supports both H(data, length) and H.Init() / H.Absorb() / H.Squeeze().
    """

    @staticmethod
    def __call__(data: bytes, length_in_bytes: int) -> bytes:
        """One-shot usage: H(data, ℓ)"""
        return hashlib.shake_256(data).digest(length_in_bytes)

    @staticmethod
    def Init() -> _Shake256Context:
        """Corresponds to H.Init() -> ctx"""
        return _Shake256Context()

    @staticmethod
    def Absorb(ctx: _Shake256Context, data: bytes) -> _Shake256Context:
        """Corresponds to H.Absorb(ctx, str) -> ctx"""
        ctx.hasher.update(data)
        return ctx  # Returning ctx allows: ctx = H.Absorb(ctx, data)

    @staticmethod
    def Squeeze(ctx: _Shake256Context, length_in_bytes: int) -> tuple[_Shake256Context, bytes]:
        """
        Corresponds to (ctx, out) = H.Squeeze(ctx, ℓ).
        Extracts the next ℓ bytes from the current offset.
        """
        new_offset = ctx.offset + length_in_bytes
        # Extract total bytes up to new_offset and slice off the newly generated part
        out = ctx.hasher.digest(new_offset)[ctx.offset:new_offset]
        ctx.offset = new_offset
        return ctx, out





class _Shake128Context:
    """Internal context holding the SHAKE-128 state and squeeze offset."""
    def __init__(self):
        self.hasher = hashlib.shake_128()
        self.offset = 0


class G_Function:
    """
    Namespace for G (SHAKE128) per FIPS 204 Section 3.7.
    """

    @staticmethod
    def __call__(data: bytes, length_in_bytes: int) -> bytes:
        """One-shot usage: G(data, ℓ)"""
        return hashlib.shake_128(data).digest(length_in_bytes)

    @staticmethod
    def Init() -> _Shake128Context:
        """Corresponds to G.Init() -> ctx"""
        return _Shake128Context()

    @staticmethod
    def Absorb(ctx: _Shake128Context, data: bytes) -> _Shake128Context:
        """Corresponds to G.Absorb(ctx, str) -> ctx"""
        ctx.hasher.update(data)
        return ctx

    @staticmethod
    def Squeeze(ctx: _Shake128Context, length_in_bytes: int) -> tuple[_Shake128Context, bytes]:
        """
        Corresponds to (ctx, out) = G.Squeeze(ctx, ℓ).
        Extracts the next ℓ bytes from the current offset.
        """
        new_offset = ctx.offset + length_in_bytes
        out = ctx.hasher.digest(new_offset)[ctx.offset:new_offset]
        ctx.offset = new_offset
        return ctx, out


# Global instance of G and H
G = G_Function()
H = H_Function()