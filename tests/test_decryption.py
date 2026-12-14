import pytest

from encryption.decrypt import decrypt_data
from encryption.encrypt import encrypt_data


PASSWORD = "Test-Only-Password-123!"


@pytest.mark.parametrize("invalid_data", [b"", b"CVLT", b"not a vault file"])
def test_reject_invalid_header(invalid_data):
    with pytest.raises(ValueError):
        decrypt_data(invalid_data, PASSWORD)


def test_reject_truncated_ciphertext():
    encrypted = encrypt_data(b"test message", PASSWORD)
    with pytest.raises(ValueError):
        decrypt_data(encrypted[:-1], PASSWORD)


def test_roundtrip_binary_data():
    data = bytes(range(256))
    assert decrypt_data(encrypt_data(data, PASSWORD), PASSWORD) == data
