"""Pure-python Salsa20 / ChaCha20 (used by Promon for bi.txt / ii.txt / jigsaw)."""
import struct

M = 0xffffffff


def _rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & M


def salsa20_block(key, nonce8, counter, rounds=20):
    c = b'expand 32-byte k' if len(key) == 32 else b'expand 16-byte k'
    k = key if len(key) == 32 else key + key
    cs = struct.unpack('<4I', c); kw = struct.unpack('<8I', k); nw = struct.unpack('<2I', nonce8)
    s = [cs[0], kw[0], kw[1], kw[2], kw[3], cs[1], nw[0], nw[1], counter & M, counter >> 32,
         cs[2], kw[4], kw[5], kw[6], kw[7], cs[3]]
    x = list(s)
    for _ in range(rounds // 2):
        for a, b, c_, d in ((0, 4, 8, 12), (5, 9, 13, 1), (10, 14, 2, 6), (15, 3, 7, 11)):
            x[b] ^= _rotl((x[a] + x[d]) & M, 7); x[c_] ^= _rotl((x[b] + x[a]) & M, 9)
            x[d] ^= _rotl((x[c_] + x[b]) & M, 13); x[a] ^= _rotl((x[d] + x[c_]) & M, 18)
        for a, b, c_, d in ((0, 1, 2, 3), (5, 6, 7, 4), (10, 11, 8, 9), (15, 12, 13, 14)):
            x[b] ^= _rotl((x[a] + x[d]) & M, 7); x[c_] ^= _rotl((x[b] + x[a]) & M, 9)
            x[d] ^= _rotl((x[c_] + x[b]) & M, 13); x[a] ^= _rotl((x[d] + x[c_]) & M, 18)
    return struct.pack('<16I', *[(x[i] + s[i]) & M for i in range(16)])


def salsa20_xor(key, nonce8, data, counter=0, rounds=20):
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        ks = salsa20_block(key, nonce8, counter + off // 64, rounds)
        ch = data[off:off + 64]
        out[off:off + len(ch)] = bytes(a ^ b for a, b in zip(ch, ks))
    return bytes(out)


def chacha20_block(key, nonce, counter, rounds=20):
    """IETF (12-byte nonce, 32-bit counter) or original (8-byte nonce, 64-bit counter)."""
    cs = struct.unpack('<4I', b'expand 32-byte k')
    kw = struct.unpack('<8I', key)
    if len(nonce) == 12:
        tail = [counter & M] + list(struct.unpack('<3I', nonce))
    else:
        tail = [counter & M, counter >> 32] + list(struct.unpack('<2I', nonce))
    s = list(cs) + list(kw) + tail
    x = list(s)

    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & M; x[d] = _rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & M; x[b] = _rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & M; x[d] = _rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & M; x[b] = _rotl(x[b] ^ x[c], 7)
    for _ in range(rounds // 2):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack('<16I', *[(x[i] + s[i]) & M for i in range(16)])


def chacha20_xor(key, nonce, data, counter=0, rounds=20):
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        ks = chacha20_block(key, nonce, counter + off // 64, rounds)
        ch = data[off:off + 64]
        out[off:off + len(ch)] = bytes(a ^ b for a, b in zip(ch, ks))
    return bytes(out)
