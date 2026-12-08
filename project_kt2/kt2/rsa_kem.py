"""Учебная инкапсуляция секрета поверх операций RSA из ЛР7."""

import secrets
from dataclasses import dataclass

from .rsa import _is_valid_prime, rsa_decrypt, rsa_encrypt, rsa_keypair


METHOD = "rsa-kem"
PUBLIC_EXPONENT = 65537
RsaKey = tuple[int, int]


@dataclass(frozen=True)
class RsaExchange:
    n: int
    e: int
    c: int


def _random_prime() -> int:
    while True:
        # Два старших бита обеспечивают 64-битный модуль, младший даёт нечётность.
        candidate = secrets.randbits(30) | 0xC0000001
        if candidate % PUBLIC_EXPONENT != 1 and _is_valid_prime(candidate):
            return candidate


def generate_keypair() -> tuple[RsaKey, RsaKey]:
    p = _random_prime()
    q = _random_prime()
    while q == p:
        q = _random_prime()
    return rsa_keypair(p, q, PUBLIC_EXPONENT)


def _validate_modulus(n: int) -> None:
    if type(n) is not int or not 15 <= n < 2**64 or n % 2 == 0:
        raise ValueError("Недопустимый модуль RSA")


def _key_parts(key: RsaKey) -> RsaKey:
    if not isinstance(key, tuple) or len(key) != 2:
        raise ValueError("Ключ RSA-KEM должен быть кортежем из двух целых чисел")
    return key


def validate_public_key(n: int, e: int) -> None:
    _validate_modulus(n)
    if type(e) is not int or not 1 < e < n or e % 2 == 0:
        raise ValueError("Недопустимый открытый показатель RSA")


def validate_encapsulation(c: int, n: int) -> None:
    _validate_modulus(n)
    if type(c) is not int or not 1 <= c < n:
        raise ValueError("Инкапсуляция RSA-KEM должна принадлежать диапазону 1..n−1")


def encapsulate(public_key: RsaKey) -> tuple[int, int]:
    n, e = _key_parts(public_key)
    validate_public_key(n, e)
    secret = 1 + secrets.randbelow(n - 1)
    return secret, rsa_encrypt(secret, public_key)


def decapsulate(c: int, private_key: RsaKey) -> int:
    n, d = _key_parts(private_key)
    validate_encapsulation(c, n)
    if type(d) is not int or not 1 < d < n or d % 2 == 0:
        raise ValueError("Недопустимый закрытый показатель RSA")
    return rsa_decrypt(c, private_key)
