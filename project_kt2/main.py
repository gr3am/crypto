"""Командный интерфейс штатного файлового сценария КТ2."""

import argparse
import sys
from pathlib import Path

from kt2 import dh, rsa_kem
from kt2.workflow import run_roundtrip


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="КТ2, вариант 6. Шифрование файла AES-128-CBC.")
    parser.add_argument("method", choices=(rsa_kem.METHOD, dh.METHOD), help="механизм получения секрета")
    parser.add_argument("source", type=Path, help="исходный файл")
    parser.add_argument("container", type=Path, help="новый контейнер JSON")
    parser.add_argument("restored", type=Path, help="новый восстановленный файл")
    args = parser.parse_args(argv)
    try:
        result = run_roundtrip(args.method, args.source, args.container, args.restored)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1

    if isinstance(result.exchange, rsa_kem.RsaExchange):
        parameters = f"RSA {result.exchange.n.bit_length()} бит"
    else:
        parameters = f"DH {result.exchange.p.bit_length()} бит, порядок группы {result.exchange.p - 1}"
    print(f"{parameters}. Секреты и ключи совпали.")
    print(f"Исходный и восстановленный файлы совпали побайтно ({result.input_size} байт).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
