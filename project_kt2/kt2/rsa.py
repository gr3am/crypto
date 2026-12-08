"""Учебные операции RSA над целыми числами."""
from .arithmetic import extended_gcd, miller_rabin, mod_inverse, mod_pow


def _is_valid_prime(value):
    """Проверяет допустимость простого множителя в учебной модели RSA."""
    if type(value) is not int or not 3 <= value < 2**32 or value % 2 == 0:
        return False
    if value < 13:
        return value in (3, 5, 7, 11)
    return miller_rabin(value, [2, 3, 5, 7, 11])


def rsa_keypair(p, q, e):
    """Возвращает ((n, e), (n, d)). При недопустимых аргументах – ValueError."""
    if not _is_valid_prime(p) or not _is_valid_prime(q) or p == q:
        raise ValueError(
            "Множители должны быть различными нечётными простыми числами от 3 до 2**32 − 1"
        )

    n = p * q
    phi = (p - 1) * (q - 1)
    if type(e) is not int or not 1 < e < phi:
        raise ValueError("Открытый показатель должен быть целым числом между 1 и φ(n)")
    if extended_gcd(e, phi)[0] != 1:
        raise ValueError("Открытый показатель должен быть взаимно прост с φ(n)")
    d = mod_inverse(phi, e)
    return (n, e), (n, d)


def _rsa_transform(value, key):
    """Проверяет аргументы и вычисляет степень по модулю из ключа."""
    if not isinstance(key, tuple) or len(key) != 2:
        raise ValueError("Ключ должен быть кортежем из двух целых чисел")
    n, exponent = key
    if type(n) is not int or type(exponent) is not int or n <= 1 or exponent <= 1:
        raise ValueError("Модуль и показатель должны быть целыми числами больше 1")
    if type(value) is not int or not 0 <= value < n:
        raise ValueError("Входное число должно быть целым и принадлежать диапазону [0, n)")
    return mod_pow(value, exponent, n)


def rsa_encrypt(m, public_key):
    """Зашифровывает целое число m из диапазона от 0 до n − 1."""
    return _rsa_transform(m, public_key)


def rsa_decrypt(c, private_key):
    """Расшифровывает целое число c из диапазона от 0 до n − 1."""
    return _rsa_transform(c, private_key)
