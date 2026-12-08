"""Штатный прямой контрольный обмен DH без публикации секретов."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from kt2 import dh
from kt2.container import SUITE_ID
from kt2.workflow import run_roundtrip, write_new_file


def run_control(source: Path, directory: Path) -> dict[str, object]:
    directory.mkdir(parents=True, exist_ok=True)
    packed = directory / "container.json"
    restored = directory / "restored.bin"
    log = directory / "protocol.json"
    if log.exists() or log.is_symlink():
        raise FileExistsError(f"Протокол опыта уже существует: {log}")

    result = run_roundtrip(dh.METHOD, source, packed, restored)
    exchange = result.exchange
    if not isinstance(exchange, dh.DhExchange):
        raise ValueError("Для контрольного опыта требуется DH")
    original = source.read_bytes()
    recovered = restored.read_bytes()
    if recovered != original:
        raise ValueError("Файлы контрольного опыта не совпали")

    details = {
        "experiment": "direct-dh",
        "suite_id": SUITE_ID,
        "connections": 1,
        "p": exchange.p,
        "g": exchange.g,
        "group_order": exchange.p - 1,
        "A": exchange.a_public,
        "B": exchange.b_public,
        "public_values_valid": True,
        "shared_secrets_equal": True,
        "keys_equal": True,
        "files_equal": True,
        "input_size": result.input_size,
        "ciphertext_size": result.ciphertext_size,
        "input_sha256": hashlib.sha256(original).hexdigest(),
        "restored_sha256": hashlib.sha256(recovered).hexdigest(),
    }
    write_new_file(log, (json.dumps(details, indent=2) + "\n").encode("utf-8"))
    return details


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Прямой контрольный обмен DH с AES-CBC")
    parser.add_argument("source", type=Path, help="учебное сообщение")
    parser.add_argument("directory", type=Path, help="каталог результатов опыта")
    args = parser.parse_args(argv)
    try:
        result = run_control(args.source, args.directory)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
