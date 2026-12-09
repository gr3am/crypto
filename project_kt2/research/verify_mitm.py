"""Независимая проверка результатов учебного эксперимента."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from kt2.container import SUITE_ID, decode
from kt2.workflow import write_new_file

from research.mitm import ExperimentResult, run_experiment


def verify(result: ExperimentResult) -> dict[str, object]:
    alice = result.alice
    relay_left = result.relay_left
    relay_right = result.relay_right
    bob = result.bob

    original = result.original

    intermediate = (
        result.directory / "relay_restored.bin"
    ).read_bytes()

    restored = (
        result.directory / "bob_restored.bin"
    ).read_bytes()

    first = decode(
        (result.directory / "alice_container.json").read_bytes()
    )

    second = decode(
        (result.directory / "bob_container.json").read_bytes()
    )

    p = alice.exchange.p
    g = alice.exchange.g

    public_values = {
        "A": alice.exchange.a_public,
        "B": bob.exchange.b_public,
        "M_A": relay_left.exchange.b_public,
        "M_B": relay_right.exchange.a_public,
    }

    public_checks = {
        name: 2 <= value <= p - 1
        for name, value in public_values.items()
    }

    substitution_performed = (
        public_values["M_A"] != public_values["B"]
        and public_values["M_B"] != public_values["A"]
    )

    return {
        "experiment": "local-mitm",
        "suite_id": SUITE_ID,
        "connections": 2,

        "p": p,
        "g": g,
        "group_order": p - 1,

        "public_values": public_values,
        "public_value_checks": public_checks,
        "public_values_valid": all(public_checks.values()),

        "substitution_performed": substitution_performed,

        "alice_relay_secrets_equal":
            alice.secret == relay_left.secret,

        "relay_bob_secrets_equal":
            relay_right.secret == bob.secret,

        "alice_bob_secrets_equal":
            alice.secret == bob.secret,

        "alice_relay_keys_equal":
            alice.key == relay_left.key,

        "relay_bob_keys_equal":
            relay_right.key == bob.key,

        "alice_bob_keys_equal":
            alice.key == bob.key,

        "salt_left": first.salt.hex(),
        "salt_right": second.salt.hex(),
        "salts_different": first.salt != second.salt,

        "iv_left": first.iv.hex(),
        "iv_right": second.iv.hex(),
        "ivs_different": first.iv != second.iv,

        "relay_message_equal": original == intermediate,
        "bob_message_equal": original == restored,
        "relay_bob_messages_equal": intermediate == restored,

        # Программа дошла до проверяющей части:
        # обе стороны приняли свои контейнеры.
        "protocol_detected_substitution": False,

        "input_size": len(original),
        "relay_message_size": len(intermediate),
        "bob_message_size": len(restored),

        "left_ciphertext_size": len(first.ciphertext),
        "right_ciphertext_size": len(second.ciphertext),

        "input_sha256":
            hashlib.sha256(original).hexdigest(),

        "relay_sha256":
            hashlib.sha256(intermediate).hexdigest(),

        "bob_sha256":
            hashlib.sha256(restored).hexdigest(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Проверка локального учебного эксперимента DH"
    )

    parser.add_argument("source", type=Path)
    parser.add_argument("directory", type=Path)

    args = parser.parse_args(argv)

    try:
        result = run_experiment(args.source, args.directory)

        details = verify(result)

        protocol = (
            json.dumps(details, indent=2, ensure_ascii=False)
            + "\n"
        )

        write_new_file(
            args.directory / "protocol.json",
            protocol.encode("utf-8"),
        )

        print(protocol)

        required = (
            "public_values_valid",
            "substitution_performed",
            "alice_relay_secrets_equal",
            "relay_bob_secrets_equal",
            "alice_relay_keys_equal",
            "relay_bob_keys_equal",
            "salts_different",
            "ivs_different",
            "relay_message_equal",
            "bob_message_equal",
            "relay_bob_messages_equal",
        )

        if not all(details[name] for name in required):
            print("Не все проверки пройдены", file=sys.stderr)
            return 1

    except (OSError, ValueError, RuntimeError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
