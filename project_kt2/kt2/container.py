"""Открытый JSON-контейнер КТ2. Схема версии 1 приведена в README."""

import base64
import json
import re
from dataclasses import dataclass

from . import dh, rsa_kem
from .dh_parameters import require_int, validate_group
from .symmetric import validate_ciphertext


VERSION = 1
SUITE_ID = 6
SALT_SIZE = 32
Exchange = rsa_kem.RsaExchange | dh.DhExchange
_ROOT_FIELDS = {"version", "suite_id", "method", "salt", "iv", "ciphertext", "exchange"}


@dataclass(frozen=True)
class Container:
    salt: bytes
    iv: bytes
    ciphertext: bytes
    exchange: Exchange


def encode(container: Container) -> bytes:
    exchange = container.exchange
    if isinstance(exchange, rsa_kem.RsaExchange):
        method = rsa_kem.METHOD
        fields = {"n": f"{exchange.n:016x}", "e": f"{exchange.e:016x}", "c": f"{exchange.c:016x}"}
    else:
        method = dh.METHOD
        fields = {
            "p": f"{exchange.p:08x}",
            "g": f"{exchange.g:08x}",
            "A": f"{exchange.a_public:08x}",
            "B": f"{exchange.b_public:08x}",
        }
    data = {
        "version": VERSION,
        "suite_id": SUITE_ID,
        "method": method,
        "salt": container.salt.hex(),
        "iv": container.iv.hex(),
        "ciphertext": base64.b64encode(container.ciphertext).decode("ascii"),
        "exchange": fields,
    }
    return (json.dumps(data, indent=2) + "\n").encode("utf-8")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Дублирующееся поле JSON: {key}")
        result[key] = value
    return result


def _check_fields(obj: object, fields: set[str], context: str) -> None:
    if not isinstance(obj, dict) or obj.keys() != fields:
        raise ValueError(f"Неверный набор полей: {context}")


def _hex_bytes(value: object, width: int, name: str) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) != 2 * width
        or re.fullmatch(r"[0-9a-f]+", value) is None
    ):
        raise ValueError(f"Поле {name} должно содержать {width} байт в строчной hex-записи")
    return bytes.fromhex(value)


def _ciphertext(value: object) -> bytes:
    if not isinstance(value, str):
        raise ValueError("Поле ciphertext должно быть строкой base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except ValueError as error:
        raise ValueError("Неверная кодировка base64 в поле ciphertext") from error
    if base64.b64encode(decoded).decode("ascii") != value:
        raise ValueError("Поле ciphertext должно быть записано в каноническом base64")
    return decoded


def _decode_exchange(method: str, fields: dict[str, object]) -> Exchange:
    if method == rsa_kem.METHOD:
        _check_fields(fields, {"n", "e", "c"}, "RSA-KEM")
        n, e, c = (int.from_bytes(_hex_bytes(fields[name], 8, name), "big") for name in ("n", "e", "c"))
        rsa_kem.validate_public_key(n, e)
        rsa_kem.validate_encapsulation(c, n)
        return rsa_kem.RsaExchange(n, e, c)

    _check_fields(fields, {"p", "g", "A", "B"}, "DH")
    p, g, a, b = (int.from_bytes(_hex_bytes(fields[name], 4, name), "big") for name in ("p", "g", "A", "B"))
    validate_group(p, g)
    require_int(a, 2, p - 1)
    require_int(b, 2, p - 1)
    return dh.DhExchange(p, g, a, b)


def decode(raw: bytes) -> Container:
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as error:
        raise ValueError("Контейнер должен быть корректным JSON в UTF-8") from error

    _check_fields(data, _ROOT_FIELDS, "контейнер")
    if type(data["version"]) is not int or data["version"] != VERSION:
        raise ValueError("Неизвестная версия контейнера")
    if type(data["suite_id"]) is not int or data["suite_id"] != SUITE_ID:
        raise ValueError("Неподдерживаемый вариант проекта")
    method = data["method"]
    if method not in (rsa_kem.METHOD, dh.METHOD):
        raise ValueError("Неизвестный механизм получения секрета")
    salt = _hex_bytes(data["salt"], SALT_SIZE, "salt")
    iv = _hex_bytes(data["iv"], 16, "iv")
    ciphertext = _ciphertext(data["ciphertext"])
    validate_ciphertext(iv, ciphertext)
    return Container(salt, iv, ciphertext, _decode_exchange(method, data["exchange"]))
