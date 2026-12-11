"""mobileappx (myRaiffeisen 26.27.0) device-token crypto, reimplemented from the original code.

Addresses (original binary, verified by Hex-Rays + Unicorn, see research/crypto3/REPORT.md section 2):
  0x72b770  PKCS5_PBKDF2_HMAC (embedded LibreSSL; HMAC_CTX_init 0x5ebb28, HMAC_Init_ex 0x5eb6a8,
            HMAC_Update 0x5eb960, HMAC_Final 0x5eb974, EVP_MD_size 0x5d480c)
  0x305d14  EVP_sha256 -> EVP_MD 0x9a3058 (NID 672, md_size 32)
  0x4d8c68  key = PBKDF2-HMAC-SHA256(secret, salt, 4096, 32)            (old notes: "device-bound KDF")
  0x5fa5d8  same KDF on raw buffers (no caller)
  0x15fb60  EVP_aes_256_cbc -> EVP_CIPHER 0x9a1a30 (NID 427, block 16, key 32, iv 16)
  0x5fbb40  iv length (EVP_CIPHER_iv_length) = 16
  0x5f8eec / 0x5f88ec   AES-256-CBC encrypt, PKCS#7 padding (EVP default); key/iv zero-extended to 32/16
  0x5f9738 / 0x5f9144   AES-256-CBC decrypt
  0x6f8718  encrypt_token(plaintext, secret, salt) -> iv16 || CBC   (iv from arc4random_buf via 0x4d891c)
  0x6f88a0  decrypt_token(blob, secret, salt)       (iv = first 16 bytes)
  0x6f8068  new token record: salt = 32 random bytes, stored as JSON-like object
            {"salt": hex(salt), "encrypted_token": hex(iv||CBC)} (keys = protected strings 0x362b50, 0x362bb8)
  0x566320  #17 marker: protected string "none" (root 0x565a18); a server-CA entry equal to it selects the
            shared CA list #31 (0x4e9840)
"""
import hashlib, os

ITERATIONS = 4096
KEY_LEN = 32
IV_LEN = 16
MARKER_17 = 'none'


def derive_key(secret: bytes, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac('sha256', secret, salt, ITERATIONS, KEY_LEN)


def _aes():
    try:
        from Crypto.Cipher import AES
        return AES
    except ImportError:
        return None


def _pad(b):
    n = 16 - len(b) % 16
    return b + bytes([n]) * n


def _unpad(b):
    n = b[-1] if b else 0
    if not 1 <= n <= 16 or b[-n:] != bytes([n]) * n:
        raise ValueError('bad padding')
    return b[:-n]


def encrypt_token(plaintext: bytes, secret: bytes, salt: bytes, iv: bytes = None) -> bytes:
    key = derive_key(secret, salt)
    iv = iv if iv is not None else os.urandom(IV_LEN)
    AES = _aes()
    if AES:
        ct = AES.new(key, AES.MODE_CBC, iv).encrypt(_pad(plaintext))
    else:
        from . import aes as _a
        rk = _a.expand_key(key); prev = iv; ct = b''
        p = _pad(plaintext)
        for i in range(0, len(p), 16):
            prev = _a.encrypt_block(rk, bytes(x ^ y for x, y in zip(p[i:i + 16], prev))); ct += prev
    return iv + ct


def decrypt_token(blob: bytes, secret: bytes, salt: bytes) -> bytes:
    key = derive_key(secret, salt)
    iv, ct = blob[:IV_LEN], blob[IV_LEN:]
    AES = _aes()
    if AES:
        return _unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ct))
    from . import aes as _a
    return _unpad(_a.cbc_decrypt(key, iv, ct))


def new_token_record(token: bytes, secret: bytes, salt: bytes = None, iv: bytes = None) -> dict:
    """Shape of the record built by 0x6f8068 (salt is 32 random bytes there)."""
    salt = salt if salt is not None else os.urandom(32)
    return {'salt': salt.hex(), 'encrypted_token': encrypt_token(token, secret, salt, iv).hex()}
