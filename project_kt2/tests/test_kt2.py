import json
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

import main
from kt2 import aes, arithmetic, dh, rsa_kem, symmetric, workflow
from kt2.container import Container, decode, encode
from research.dh_control import run_control
from support.kt2_kdf import derive_key


AES_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
AES_INPUT = bytes.fromhex("00112233445566778899aabbccddeeff")
AES_EXPECTED = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")


@pytest.mark.parametrize("block", [bytes(16), bytes(range(16)), bytes([255]) * 16])
def test_aes_inverse(block):
    assert aes.decrypt_block(aes.encrypt_block(block, AES_KEY), AES_KEY) == block


def test_aes_known_vector():
    assert aes.encrypt_block(AES_INPUT, AES_KEY) == AES_EXPECTED
    assert aes.decrypt_block(AES_EXPECTED, AES_KEY) == AES_INPUT


def test_cbc_known_vector_and_full_padding():
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    iv = bytes(range(16))
    data = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a" "ae2d8a571e03ac9c9eb76fac45af8e51")
    expected = bytes.fromhex("7649abac8119b246cee98e9b12e9197d" "5086cb9b507219ee95db113a917678b2")
    ciphertext = symmetric.encrypt(data, key, iv)
    assert len(ciphertext) == 48
    assert ciphertext[:32] == expected
    assert symmetric.decrypt(ciphertext, key, iv) == data


@pytest.mark.parametrize("a,b,expected", [(973, 301, 7), (-14, 21, 7), (0, 0, 0), (0, -5, 5)])
def test_bezout(a, b, expected):
    divisor, x, y = arithmetic.extended_gcd(a, b)
    assert divisor == expected == a * x + b * y


def test_arithmetic_edge_cases():
    assert arithmetic.mod_inverse(11, -7) == 3
    assert arithmetic.mod_pow(0, 0, 7) == 1
    assert arithmetic.mod_pow(0, 0, 1) == 0
    assert arithmetic.mod_pow(-2, 5, 7) == 3
    with pytest.raises(ValueError):
        arithmetic.mod_inverse(12, 8)
    with pytest.raises(ValueError):
        arithmetic.mod_pow(2, -1, 1)
    assert arithmetic.miller_rabin(2047, [2])
    assert not arithmetic.miller_rabin(2047, [2, 3])
    with pytest.raises(ValueError):
        arithmetic.miller_rabin(9, [2, 8])


def test_rsa_kem_independent_keys():
    public_key, private_key = rsa_kem.generate_keypair()
    assert public_key[0].bit_length() == 64
    z1, c = rsa_kem.encapsulate(public_key)
    z2 = rsa_kem.decapsulate(c, private_key)
    assert z1 == z2 and 1 <= c < public_key[0]
    salt = bytes(range(32))
    key1 = derive_key(z1, public_key[0], rsa_kem.METHOD, 6, salt)
    key2 = derive_key(z2, private_key[0], rsa_kem.METHOD, 6, salt)
    assert len(key1) == 16 and key1 == key2


@pytest.mark.parametrize("c", [0, -1, 3233, True, 27.0])
def test_rsa_kem_rejects_bad_encapsulation(c):
    with pytest.raises(ValueError, match="Инкапсуляция"):
        rsa_kem.decapsulate(c, (3233, 2753))


@pytest.mark.parametrize(
    "key",
    [None, (), (3233,), (3233, 17, 1), [3233, 17], ("3233", 17), (3233, True),
     (2, 17), (3234, 17), (2**64 + 1, 17), (3233, 1), (3233, 18), (3233, 3233)],
)
def test_rsa_kem_rejects_malformed_keys(key):
    with pytest.raises(ValueError):
        rsa_kem.encapsulate(key)
    with pytest.raises(ValueError):
        rsa_kem.decapsulate(1, key)


@pytest.mark.parametrize("secret", [1, 53, 61, 3232])
def test_rsa_kem_with_valid_small_key(secret, monkeypatch):
    def randbelow(upper):
        assert upper == 3232
        return secret - 1

    monkeypatch.setattr(rsa_kem.secrets, "randbelow", randbelow)
    produced, encapsulation = rsa_kem.encapsulate((3233, 17))
    assert 1 <= encapsulation < 3233
    assert rsa_kem.decapsulate(encapsulation, (3233, 2753)) == produced == secret


def test_dh_independent_keys():
    alice = dh.DhParticipant.generate()
    bob = dh.DhParticipant.generate()
    z1 = alice.shared_secret(bob.public)
    z2 = bob.shared_secret(alice.public)
    salt = bytes(range(32))
    key1 = derive_key(z1, alice.p, dh.METHOD, 6, salt)
    key2 = derive_key(z2, bob.p, dh.METHOD, 6, salt)
    assert z1 == z2
    assert len(key1) == 16 and key1 == key2
    assert dh.dh_shared(29, 2, 28) == 1


def test_dh_requests_a_new_exponent_per_participant(monkeypatch):
    values = iter((0, 25))
    calls = []

    def randbelow(upper):
        calls.append(upper)
        return next(values)

    monkeypatch.setattr(dh.secrets, "randbelow", randbelow)
    assert dh.DhParticipant.generate(29, 2).private == 2
    assert dh.DhParticipant.generate(29, 2).private == 27
    assert calls == [26, 26]


def test_rsa_requests_a_new_secret_per_encapsulation(monkeypatch):
    values = iter((0, 3231))
    calls = []

    def randbelow(upper):
        calls.append(upper)
        return next(values)

    monkeypatch.setattr(rsa_kem.secrets, "randbelow", randbelow)
    public = (3233, 17)
    assert rsa_kem.encapsulate(public)[0] == 1
    assert rsa_kem.encapsulate(public)[0] == 3232
    assert calls == [3232, 3232]


@pytest.mark.parametrize("method", ["rsa-kem", "dh"])
@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 33, 256])
def test_file_roundtrip(method, size, tmp_path, capsys):
    source = tmp_path / "input.bin"
    packed = tmp_path / "container.json"
    restored = tmp_path / "restored.bin"
    source.write_bytes(bytes(range(size)))

    assert main.main([method, str(source), str(packed), str(restored)]) == 0
    output = capsys.readouterr()
    assert "совпали побайтно" in output.out and not output.err
    assert restored.read_bytes() == source.read_bytes()
    data = json.loads(packed.read_bytes())
    assert set(data) == {"version", "suite_id", "method", "salt", "iv", "ciphertext", "exchange"}
    assert data["method"] == method
    names = {"n", "e", "c"} if method == "rsa-kem" else {"p", "g", "A", "B"}
    assert set(data["exchange"]) == names
    container = decode(packed.read_bytes())
    assert len(container.salt) == 32 and len(container.iv) == 16
    assert len(container.ciphertext) == 16 * (size // 16 + 1)


@pytest.mark.parametrize(
    "exchange", [rsa_kem.RsaExchange(3233, 17, 2790), dh.DhExchange(29, 2, 6, 7)]
)
def test_container_preserves_leading_zeroes(exchange):
    original = Container(bytes(32), bytes(16), bytes(16), exchange)
    packed = encode(original)
    expected_width = 16 if isinstance(exchange, rsa_kem.RsaExchange) else 8
    assert all(len(value) == expected_width for value in json.loads(packed)["exchange"].values())
    assert decode(packed) == original


@pytest.mark.parametrize(
    "field,value",
    [
        ("salt", b"\0"),
        ("salt", bytearray(32)),
        ("iv", b""),
        ("iv", "00" * 16),
        ("ciphertext", b""),
        ("ciphertext", b"\0"),
        ("ciphertext", [0] * 16),
        ("exchange", None),
        ("exchange", rsa_kem.RsaExchange(2**64 + 1, 17, 1)),
        ("exchange", rsa_kem.RsaExchange(3233, 17, 0)),
        ("exchange", dh.DhExchange(29, 4, 6, 7)),
        ("exchange", dh.DhExchange(29, 2, 6, 29)),
    ],
)
def test_container_encoder_rejects_invalid_fields(field, value):
    container = Container(bytes(32), bytes(16), bytes(16), rsa_kem.RsaExchange(3233, 17, 2790))
    with pytest.raises(ValueError):
        encode(replace(container, **{field: value}))


def _encoded_fields(method="rsa-kem"):
    exchange = rsa_kem.RsaExchange(3233, 17, 2790) if method == "rsa-kem" else dh.DhExchange(29, 2, 6, 7)
    return json.loads(encode(Container(bytes(32), bytes(16), bytes(16), exchange)))


@pytest.mark.parametrize(
    "name,value",
    [
        ("version", 2),
        ("version", True),
        ("suite_id", 5),
        ("suite_id", "6"),
        ("method", "unknown"),
        ("method", True),
        ("salt", "00" * 31),
        ("salt", "00" * 31 + "a "),
        ("iv", "00" * 17),
        ("iv", "00" * 15),
        ("ciphertext", ""),
        ("ciphertext", "AA=="),
        ("ciphertext", "****"),
        ("ciphertext", 16),
        ("exchange", []),
    ],
)
def test_container_rejects_invalid_fields(name, value):
    data = _encoded_fields()
    data[name] = value
    with pytest.raises(ValueError):
        decode(json.dumps(data).encode())


@pytest.mark.parametrize("raw", [b"{}", b"null", b"{", b'{"version":1,"version":1}', b"\xff"])
def test_container_rejects_malformed_input(raw):
    with pytest.raises(ValueError):
        decode(raw)


@pytest.mark.parametrize(
    "method,name,value",
    [
        ("rsa-kem", "n", "0000000000000002"),
        ("rsa-kem", "e", "0000000000000002"),
        ("rsa-kem", "c", "0000000000000000"),
        ("rsa-kem", "c", "0000000000000ca1"),
        ("rsa-kem", "c", "0a"),
        ("dh", "p", "0000001b"),
        ("dh", "g", "00000004"),
        ("dh", "A", "00000001"),
        ("dh", "B", "0000001d"),
        ("dh", "B", "000000001c"),
    ],
)
def test_container_rejects_bad_exchange(method, name, value):
    data = _encoded_fields(method)
    data["exchange"][name] = value
    with pytest.raises(ValueError):
        decode(json.dumps(data).encode())


@pytest.mark.parametrize("suffix", [b"\x00", b"\x01\x02", b"\x11"])
def test_cbc_rejects_invalid_padding(suffix):
    block = bytes(16 - len(suffix)) + suffix
    ciphertext = aes.encrypt_block(block, AES_KEY)
    with pytest.raises(ValueError, match="PKCS#7"):
        symmetric.decrypt(ciphertext, AES_KEY, bytes(16))


def test_cli_error_for_missing_input(tmp_path, capsys):
    packed, restored = tmp_path / "packed", tmp_path / "restored"
    assert main.main(["dh", str(tmp_path / "missing"), str(packed), str(restored)]) == 1
    output = capsys.readouterr()
    assert "Ошибка" in output.err and not output.out
    assert not packed.exists() and not restored.exists()


def test_cli_error_for_unknown_method(tmp_path, capsys):
    with pytest.raises(SystemExit) as failure:
        main.main(["unknown", "input.bin", "container.json", "restored.bin"])
    assert failure.value.code == 2
    assert not capsys.readouterr().out


def test_cli_protects_existing_files(tmp_path, capsys):
    source = tmp_path / "input.bin"
    source.write_bytes(b"input")
    packed, restored = tmp_path / "packed", tmp_path / "restored"
    restored.write_bytes(b"existing")
    assert main.main(["dh", str(source), str(packed), str(restored)]) == 1
    assert main.main(["dh", str(source), str(packed), str(source)]) == 1
    assert not capsys.readouterr().out
    assert source.read_bytes() == b"input"
    assert restored.read_bytes() == b"existing"
    assert not packed.exists()


def test_failed_write_removes_incomplete_file(tmp_path, monkeypatch):
    destination = tmp_path / "output.bin"
    original_fdopen = workflow.os.fdopen

    @contextmanager
    def interrupted_write(descriptor, mode):
        with original_fdopen(descriptor, mode) as stream:
            def fail_write(_data):
                stream.write(b"partial")
                raise OSError("Имитированная ошибка записи")

            yield SimpleNamespace(write=fail_write)

    monkeypatch.setattr(workflow.os, "fdopen", interrupted_write)
    with pytest.raises(OSError, match="Имитированная"):
        workflow.write_new_file(destination, b"complete")
    assert not destination.exists()


def test_file_cycle_really_reopens_the_container(tmp_path, monkeypatch):
    source = tmp_path / "input.bin"
    packed, restored = tmp_path / "packed", tmp_path / "restored"
    source.write_bytes(b"data")
    write = workflow.write_new_file

    def write_invalid_container(path, data):
        write(path, b"{}" if path == packed else data)

    monkeypatch.setattr(workflow, "write_new_file", write_invalid_container)
    with pytest.raises(ValueError, match="полей"):
        workflow.run_roundtrip("rsa-kem", source, packed, restored)
    assert not restored.exists()


@pytest.mark.parametrize("method", ["rsa-kem", "dh"])
def test_cli_checks_restored_file_after_writing(method, tmp_path, monkeypatch, capsys):
    source = tmp_path / "input.bin"
    packed, restored = tmp_path / "packed", tmp_path / "restored"
    source.write_bytes(b"0123456789")
    write = workflow.write_new_file

    def write_truncated_result(path, data):
        write(path, data[:1] if path == restored else data)

    monkeypatch.setattr(workflow, "write_new_file", write_truncated_result)
    assert main.main([method, str(source), str(packed), str(restored)]) == 1
    output = capsys.readouterr()
    assert not output.out
    assert "Записанный восстановленный файл отличается от исходного" in output.err
    assert restored.read_bytes() == b"0"


def test_direct_dh_control(tmp_path):
    source = Path(__file__).resolve().parents[1] / "fixtures" / "message.txt"
    destination = tmp_path / "control"
    result = run_control(source, destination)
    stored = json.loads((destination / "protocol.json").read_bytes())
    assert stored == result
    assert result["connections"] == 1
    for field in ("shared_secrets_equal", "keys_equal", "files_equal", "public_values_valid"):
        assert result[field] is True
    assert result["input_sha256"] == result["restored_sha256"]
    assert (destination / "restored.bin").read_bytes() == source.read_bytes()
    exchange = decode((destination / "container.json").read_bytes()).exchange
    assert exchange == dh.DhExchange(result["p"], result["g"], result["A"], result["B"])
