def extended_gcd(a, b):
    previous_r, r = abs(a), abs(b)
    previous_x, x = 1, 0
    previous_y, y = 0, 1

    while r:
        quotient, remainder = divmod(previous_r, r)
        previous_r, r = r, remainder
        previous_x, x = x, previous_x - quotient * x
        previous_y, y = y, previous_y - quotient * y

    if a < 0:
        previous_x = -previous_x
    if b < 0:
        previous_y = -previous_y
    return previous_r, previous_x, previous_y


def mod_inverse(m, a):
    if m <= 1:
        raise ValueError("Модуль должен быть больше 1")

    gcd, _, coefficient = extended_gcd(m, a)
    if gcd != 1:
        raise ValueError("Обратный элемент не существует")
    return coefficient % m


def mod_pow(base, exponent, modulus):
    if exponent < 0 or modulus < 1:
        raise ValueError("Показатель должен быть неотрицательным, а модуль положительным")
    if modulus == 1:
        return 0

    result = 1
    factor = base % modulus
    while exponent:
        if exponent & 1:
            result = result * factor % modulus
        factor = factor * factor % modulus
        exponent >>= 1
    return result


def miller_rabin(n, bases):
    if n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0:
        return False

    if not isinstance(bases, (list, tuple)) or not bases:
        raise ValueError("Требуется непустой список или кортеж оснований")
    for base in bases:
        if not isinstance(base, int) or not 2 <= base <= n - 2:
            raise ValueError("Основания должны быть целыми числами от 2 до n - 2")

    n_minus_one = n - 1
    d = n_minus_one
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1

    for base in bases:
        x = mod_pow(base, d, n)
        if x in (1, n_minus_one):
            continue

        for _ in range(s - 1):
            x = x * x % n
            if x == n_minus_one:
                break
            if x == 1:
                return False
        else:
            return False

    return True
