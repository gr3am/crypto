"""Локальный учебный эксперимент DH с посредником."""

import secrets
from dataclasses import dataclass, field
from pathlib import Path

from kt2 import dh, symmetric
from kt2.aes import BLOCK_SIZE
from kt2.container import (
    SALT_SIZE,
    SUITE_ID,
    Container,
    encode,
    decode,
)
from kt2.workflow import write_new_file
from support.kt2_kdf import derive_key


@dataclass(frozen=True)
class Session:
    exchange: dh.DhExchange
    salt: bytes
    secret: int = field(repr=False)
    key: bytes = field(repr=False)


@dataclass(frozen=True)
class ExperimentResult:
    alice: Session
    relay_left: Session
    relay_right: Session
    bob: Session
    original: bytes
    directory: Path


def establish_session(
    participant: dh.DhParticipant,
    exchange: dh.DhExchange,
    salt: bytes,
    sender: bool,
) -> Session:
    """Независимое вычисление секрета и ключа участником."""

    if (participant.p, participant.g) != (exchange.p, exchange.g):
        raise ValueError("Параметры группы не совпадают")

    own_public = (
        exchange.a_public if sender else exchange.b_public
    )

    peer_public = (
        exchange.b_public if sender else exchange.a_public
    )

    if participant.public != own_public:
        raise ValueError("Собственное открытое значение не совпадает")

    secret = participant.shared_secret(peer_public)

    key = derive_key(
        secret,
        participant.p,
        dh.METHOD,
        SUITE_ID,
        salt,
    )

    return Session(exchange, salt, secret, key)


def encrypt_message(message: bytes, session: Session) -> bytes:
    """Формирование контейнера для учебного сеанса."""

    iv = secrets.token_bytes(BLOCK_SIZE)

    ciphertext = symmetric.encrypt(
        message,
        session.key,
        iv,
    )

    return encode(
        Container(
            session.salt,
            iv,
            ciphertext,
            session.exchange,
        )
    )


def decrypt_message(container: bytes, session: Session) -> bytes:
    """Чтение контейнера и восстановление сообщения."""

    received = decode(container)

    if received.exchange != session.exchange:
        raise ValueError("Параметры контейнера не совпадают")

    if received.salt != session.salt:
        raise ValueError("Значение salt не совпадает")

    return symmetric.decrypt(
        received.ciphertext,
        session.key,
        received.iv,
    )


def relay_forward(
    container: bytes,
    own_left: Session,
    own_right: Session,
) -> tuple[bytes, bytes]:
    """Действия посредника только с его собственными сеансами."""

    recovered = decrypt_message(container, own_left)

    outgoing = encrypt_message(recovered, own_right)

    return recovered, outgoing


def run_experiment(
    source: Path,
    directory: Path,
) -> ExperimentResult:
    """Выполнение основного учебного эксперимента."""

    original = source.read_bytes()

    # Все участники используют одну группу DH.
    alice = dh.DhParticipant.generate()
    bob = dh.DhParticipant.generate(alice.p, alice.g)

    # Два независимых состояния посредника.
    relay_left = dh.DhParticipant.generate(alice.p, alice.g)
    relay_right = dh.DhParticipant.generate(alice.p, alice.g)

    if relay_left.public == bob.public:
        raise ValueError("Повторите опыт с новыми параметрами")

    if relay_right.public == alice.public:
        raise ValueError("Повторите опыт с новыми параметрами")

    # Открытые параметры двух учебных соединений.
    left_exchange = dh.DhExchange(
        alice.p,
        alice.g,
        alice.public,
        relay_left.public,
    )

    right_exchange = dh.DhExchange(
        alice.p,
        alice.g,
        relay_right.public,
        bob.public,
    )

    # Отдельная соль для каждого соединения.
    left_salt = secrets.token_bytes(SALT_SIZE)
    right_salt = secrets.token_bytes(SALT_SIZE)

    # Каждый участник вычисляет собственный секрет и ключ.
    alice_session = establish_session(
        alice, left_exchange, left_salt, True
    )

    relay_left_session = establish_session(
        relay_left, left_exchange, left_salt, False
    )

    relay_right_session = establish_session(
        relay_right, right_exchange, right_salt, True
    )

    bob_session = establish_session(
        bob, right_exchange, right_salt, False
    )

    directory.mkdir(parents=True, exist_ok=False)

    # Первое учебное соединение.
    first_container = directory / "alice_container.json"

    write_new_file(
        first_container,
        encrypt_message(original, alice_session),
    )

    # Посреднику передаются только контейнер
    # и его собственные сеансовые данные.
    intermediate, outgoing = relay_forward(
        first_container.read_bytes(),
        relay_left_session,
        relay_right_session,
    )

    write_new_file(
        directory / "relay_restored.bin",
        intermediate,
    )

    # Второе учебное соединение.
    second_container = directory / "bob_container.json"

    write_new_file(second_container, outgoing)

    restored = decrypt_message(
        second_container.read_bytes(),
        bob_session,
    )

    write_new_file(
        directory / "bob_restored.bin",
        restored,
    )

    # Данные передаются отдельной проверяющей программе.
    return ExperimentResult(
        alice_session,
        relay_left_session,
        relay_right_session,
        bob_session,
        original,
        directory,
    )
