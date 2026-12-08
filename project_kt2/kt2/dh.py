"""Вычисления протокола Диффи–Хеллмана."""
import secrets
from dataclasses import dataclass, field

from .dh_parameters import require_int, validate_group, validate_modulus
from .arithmetic import mod_pow


METHOD = "dh"

# Пара из открытых тестов ЛР8. Порядок полной группы равен P - 1.
P = 4294967291
G = 2


def dh_public(p, g, private):
    validate_group(p, g)
    require_int(private, 2, p - 2)
    return mod_pow(g, private, p)


def dh_shared(p, private, peer_public):
    validate_modulus(p)
    require_int(private, 2, p - 2)
    require_int(peer_public, 2, p - 1)
    return mod_pow(peer_public, private, p)


@dataclass(frozen=True)
class DhExchange:
    p: int
    g: int
    a_public: int
    b_public: int


@dataclass(frozen=True)
class DhParticipant:
    p: int
    g: int
    private: int = field(repr=False)
    public: int

    @classmethod
    def generate(cls, p: int = P, g: int = G) -> "DhParticipant":
        validate_group(p, g)
        private = 2 + secrets.randbelow(p - 3)
        return cls(p, g, private, dh_public(p, g, private))

    def shared_secret(self, peer_public: int) -> int:
        return dh_shared(self.p, self.private, peer_public)
