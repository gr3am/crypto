"""Соединение AES-128 из ЛР4 и CBC из ЛР5."""

from functools import partial

from .aes import BLOCK_SIZE, decrypt_rounds, encrypt_rounds, expand_key
from .modes import cbc_decrypt, cbc_encrypt


def _validate_iv(iv: bytes) -> None:
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV AES-CBC должен содержать 16 байт")


def validate_ciphertext(iv: bytes, ciphertext: bytes) -> None:
    _validate_iv(iv)
    if not ciphertext or len(ciphertext) % BLOCK_SIZE:
        raise ValueError("Длина шифртекста должна быть ненулевой и кратной 16")


def encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    _validate_iv(iv)
    block_encrypt = partial(encrypt_rounds, round_keys=expand_key(key))
    return cbc_encrypt(block_encrypt, iv, data)


def decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    validate_ciphertext(iv, ciphertext)
    block_decrypt = partial(decrypt_rounds, round_keys=expand_key(key))
    return cbc_decrypt(block_decrypt, iv, ciphertext)
