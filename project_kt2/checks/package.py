
"""Собирает полный технический ZIP с исходным комплектом KDF."""

import argparse
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile


ROOT = Path(__file__).resolve().parents[1]

CONTENTS = (
    "README.md",
    "PROGRESS.md",
    "main.py",
    "pytest.ini",
    "kt2/__init__.py",
    "kt2/aes.py",
    "kt2/arithmetic.py",
    "kt2/container.py",
    "kt2/dh.py",
    "kt2/dh_parameters.py",
    "kt2/modes.py",
    "kt2/rsa.py",
    "kt2/rsa_kem.py",
    "kt2/symmetric.py",
    "kt2/workflow.py",
    "support/README_KT2.md",
    "support/kt2_kdf.py",
    "support/test_kt2_kdf.py",
    "fixtures/message.txt",
    "fixtures/empty.bin",
    "fixtures/byte-values.bin",
    "research/README.md",
    "research/dh_control.py",
    "research/mitm.py",
    "research/verify_mitm.py",
    "research/control_protocol.json",
    "research/results/control-02/protocol.json",
    "research/results/control-02/container.json",
    "research/results/control-02/restored.bin",
    "research/results/control-02/exit_code.txt",
    "research/results/mitm-02/protocol.json",
    "research/results/mitm-02/alice_container.json",
    "research/results/mitm-02/bob_container.json",
    "research/results/mitm-02/bob_restored.bin",
    "research/results/mitm-02/relay_restored.bin",
    "research/results/mitm-02/exit_code.txt",
    "checks/SOURCES.md",
    "checks/TEST_LOG.md",
    "checks/package.py",
    "tests/test_kt2.py",
)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "output",
        type=Path,
        help="имя нового архива ZIP"
    )
    output = parser.parse_args().output

    for member in CONTENTS:
        if not (ROOT / member).is_file():
            parser.error(f"Отсутствует обязательный файл {member}")

    output.parent.mkdir(parents=True, exist_ok=True)

    with ZipFile(output, "x", ZIP_DEFLATED) as archive:
        for member in CONTENTS:
            archive.write(ROOT / member, f"kt2-v6/{member}")

    print(output)


if __name__ == "__main__":
    main()
