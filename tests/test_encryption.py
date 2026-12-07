
import pytest

from encryption.encrypt import encrypt_data
from encryption.decrypt import decrypt_data


DATA = b"CryptoVault Security Test"
PASSWORD = "Dummy-Test-Password-123!"


def test_correct_password():
    encrypted = encrypt_data(DATA, PASSWORD)
    assert decrypt_data(encrypted, PASSWORD) == DATA


def test_wrong_password():
    encrypted = encrypt_data(DATA, PASSWORD)

    with pytest.raises(ValueError):
        decrypt_data(encrypted, "WrongPassword")


def test_random_encryption():
    first = encrypt_data(DATA, PASSWORD)
    second = encrypt_data(DATA, PASSWORD)

    assert first != second


def test_tampered_file():
    encrypted = bytearray(encrypt_data(DATA, PASSWORD))

    encrypted[-1] ^= 1

    with pytest.raises(ValueError):
        decrypt_data(bytes(encrypted), PASSWORD)


def test_empty_password():
    with pytest.raises(ValueError):
        encrypt_data(DATA, "")


def test_empty_file():
    encrypted = encrypt_data(b"", PASSWORD)
    assert decrypt_data(encrypted, PASSWORD) == b""

