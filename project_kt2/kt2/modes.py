def _as_bytes(data):
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Ожидаются bytes или bytearray")
    return bytes(data)


def _xor(left, right):
    return bytes(a ^ b for a, b in zip(left, right))


def _apply_block(operation, block):
    result = _as_bytes(operation(block))
    if len(result) != len(block):
        raise ValueError("Блочный шифр вернул блок неверной длины")
    return result


def pad(data, block_size):
    if type(block_size) is not int or not 1 <= block_size <= 255:
        raise ValueError("Размер блока PKCS#7 должен быть целым числом от 1 до 255")
    data = _as_bytes(data)
    padding_size = block_size - len(data) % block_size
    return data + bytes([padding_size]) * padding_size


def unpad(data):
    data = _as_bytes(data)
    if not data:
        raise ValueError("Нет набивки PKCS#7")
    padding_size = data[-1]
    if (not 1 <= padding_size <= len(data)
            or data[-padding_size:] != bytes([padding_size]) * padding_size):
        raise ValueError("Неверная набивка PKCS#7")
    return data[:-padding_size]


def cbc_encrypt(encrypt_block, iv, data):
    previous = _as_bytes(iv)
    block_size = len(previous)
    padded = pad(data, block_size)
    ciphertext = bytearray()
    for offset in range(0, len(padded), block_size):
        block = padded[offset:offset + block_size]
        previous = _apply_block(encrypt_block, _xor(block, previous))
        ciphertext.extend(previous)
    return bytes(ciphertext)


def cbc_decrypt(decrypt_block, iv, data):
    previous = _as_bytes(iv)
    data = _as_bytes(data)
    block_size = len(previous)
    if not 1 <= block_size <= 255:
        raise ValueError("IV должен содержать один блок длиной от 1 до 255 байт")
    if not data or len(data) % block_size:
        raise ValueError("Длина шифртекста CBC должна быть ненулевой и кратной размеру блока")

    plaintext = bytearray()
    for offset in range(0, len(data), block_size):
        block = data[offset:offset + block_size]
        plaintext.extend(_xor(_apply_block(decrypt_block, block), previous))
        previous = block
    if plaintext[-1] > block_size:
        raise ValueError("Набивка PKCS#7 не может превышать размер блока")
    return unpad(plaintext)
