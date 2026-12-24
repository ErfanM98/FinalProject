import hashlib

class _ShakeContext:
    """Internal context holding the SHAKE state and buffered squeeze cursor."""
    __slots__ = ("hasher", "offset", "_buf", "_buf_pos", "_chunk_size")

    def __init__(self, hasher, chunk_size: int) -> None:
        self.hasher = hasher
        self.offset = 0
        self._buf = b""
        self._buf_pos = 0
        self._chunk_size = chunk_size


def _squeeze_buffered(ctx: _ShakeContext, length_in_bytes: int) -> tuple[_ShakeContext, bytes]:
    end_pos = ctx._buf_pos + length_in_bytes
    if end_pos > len(ctx._buf):
        unread = ctx._buf[ctx._buf_pos:]
        need = length_in_bytes - len(unread)
        fetch = max(need, ctx._chunk_size)
        consumed_end = ctx.offset + len(unread)
        new_total = consumed_end + fetch
        full = ctx.hasher.digest(new_total)
        ctx._buf = unread + full[consumed_end:new_total]
        ctx._buf_pos = 0
        end_pos = length_in_bytes
    out = ctx._buf[ctx._buf_pos:end_pos]
    ctx._buf_pos = end_pos
    ctx.offset += length_in_bytes
    return ctx, out

class _Shake256Context(_ShakeContext):
    """Internal context holding the SHAKE-256 state and squeeze offset."""
    def __init__(self):
        super().__init__(hashlib.shake_256(), 272)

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
        ctx._buf = b""
        ctx._buf_pos = 0
        return ctx  # Returning ctx allows: ctx = H.Absorb(ctx, data)

    @staticmethod
    def Squeeze(ctx: _Shake256Context, length_in_bytes: int) -> tuple[_Shake256Context, bytes]:
        """
        Corresponds to (ctx, out) = H.Squeeze(ctx, ℓ).
        Extracts the next ℓ bytes from the current offset.
        """
        return _squeeze_buffered(ctx, length_in_bytes)





class _Shake128Context(_ShakeContext):
    """Internal context holding the SHAKE-128 state and squeeze offset."""
    def __init__(self):
        super().__init__(hashlib.shake_128(), 840)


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
        ctx._buf = b""
        ctx._buf_pos = 0
        return ctx

    @staticmethod
    def Squeeze(ctx: _Shake128Context, length_in_bytes: int) -> tuple[_Shake128Context, bytes]:
        """
        Corresponds to (ctx, out) = G.Squeeze(ctx, ℓ).
        Extracts the next ℓ bytes from the current offset.
        """
        return _squeeze_buffered(ctx, length_in_bytes)

# Global instance of G and H
G = G_Function()
H = H_Function()