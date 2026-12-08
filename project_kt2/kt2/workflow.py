"""Штатные сценарии отправителя и получателя в одном процессе."""

import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from . import dh, rsa_kem, symmetric
from .container import SALT_SIZE, SUITE_ID, Container, Exchange, decode, encode
from .aes import BLOCK_SIZE


@dataclass(frozen=True)
class RsaRecipient:
    public_key: rsa_kem.RsaKey
    private_key: rsa_kem.RsaKey = field(repr=False)


@dataclass(frozen=True)
class RoundTripResult:
    exchange: Exchange
    input_size: int
    ciphertext_size: int


def _sender_exchange(
    method: str,
) -> tuple[Exchange, int, RsaRecipient | dh.DhParticipant]:
    if method == rsa_kem.METHOD:
        public, private = rsa_kem.generate_keypair()
        secret, encapsulation = rsa_kem.encapsulate(public)
        return rsa_kem.RsaExchange(*public, encapsulation), secret, RsaRecipient(public, private)
    if method == dh.METHOD:
        alice = dh.DhParticipant.generate()
        bob = dh.DhParticipant.generate(alice.p, alice.g)
        exchange = dh.DhExchange(alice.p, alice.g, alice.public, bob.public)
        return exchange, alice.shared_secret(bob.public), bob
    raise ValueError("Неизвестный механизм получения секрета")


def _recipient_secret(exchange: Exchange, recipient: RsaRecipient | dh.DhParticipant) -> int:
    if isinstance(exchange, rsa_kem.RsaExchange) and isinstance(recipient, RsaRecipient):
        if (exchange.n, exchange.e) != recipient.public_key:
            raise ValueError("Открытый ключ в контейнере отличается от ключа получателя")
        return rsa_kem.decapsulate(exchange.c, recipient.private_key)
    if isinstance(exchange, dh.DhExchange) and isinstance(recipient, dh.DhParticipant):
        if (exchange.p, exchange.g, exchange.b_public) != (recipient.p, recipient.g, recipient.public):
            raise ValueError("Открытые параметры контейнера не совпадают с состоянием получателя DH")
        return recipient.shared_secret(exchange.a_public)
    raise ValueError("Механизм контейнера отличается от механизма получателя")


def _derive_key(secret: int, exchange: Exchange, salt: bytes) -> bytes:
    try:
        from support.kt2_kdf import derive_key
    except ModuleNotFoundError as error:
        if error.name not in {"support", "support.kt2_kdf"}:
            raise
        raise RuntimeError(
            "Не найден выданный KDF (support/kt2_kdf.py). Подключите комплект по README.md"
        ) from error

    if isinstance(exchange, rsa_kem.RsaExchange):
        return derive_key(secret, exchange.n, rsa_kem.METHOD, SUITE_ID, salt)
    return derive_key(secret, exchange.p, dh.METHOD, SUITE_ID, salt)


def write_new_file(destination: Path, data: bytes) -> None:
    """Записывает новый файл. При ошибке записи убирает неполный результат."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(destination, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
    except OSError:
        destination.unlink(missing_ok=True)
        raise


def run_roundtrip(method: str, source: Path, packed: Path, restored: Path) -> RoundTripResult:
    """Сохраняет, заново читает и расшифровывает контейнер для одного файла."""
    if len({source.resolve(), packed.resolve(), restored.resolve()}) != 3:
        raise ValueError("Для входа, контейнера и восстановленного файла нужны разные пути")
    for path in (packed, restored):
        if path.exists() or path.is_symlink():
            raise FileExistsError(f"Выходной путь уже существует: {path}")

    original = source.read_bytes()
    exchange, sender_secret, recipient = _sender_exchange(method)
    salt = secrets.token_bytes(SALT_SIZE)
    iv = secrets.token_bytes(BLOCK_SIZE)
    sender_key = _derive_key(sender_secret, exchange, salt)
    ciphertext = symmetric.encrypt(original, sender_key, iv)
    write_new_file(packed, encode(Container(salt, iv, ciphertext, exchange)))

    received = decode(packed.read_bytes())
    recipient_secret = _recipient_secret(received.exchange, recipient)
    recipient_key = _derive_key(recipient_secret, received.exchange, received.salt)
    if sender_secret != recipient_secret:
        raise ValueError("У отправителя и получателя получились разные секреты")
    if sender_key != recipient_key:
        raise ValueError("У отправителя и получателя получились разные ключи")

    recovered = symmetric.decrypt(received.ciphertext, recipient_key, received.iv)
    if recovered != original:
        raise ValueError("Восстановленные данные отличаются от исходных")
    write_new_file(restored, recovered)
    if restored.read_bytes() != original:
        raise ValueError("Записанный восстановленный файл отличается от исходного")
    return RoundTripResult(received.exchange, len(original), len(received.ciphertext))
