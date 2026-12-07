
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from encryption.key_manager import (
    derive_key,
    SALT_SIZE,
    NONCE_SIZE,
    MAGIC
)


def decrypt_data(encrypted_data, password):

    start = len(MAGIC)
    salt_end = start + SALT_SIZE
    nonce_end = salt_end + NONCE_SIZE

    if (
        len(encrypted_data) < nonce_end + 16
        or not encrypted_data.startswith(MAGIC)
    ):
        raise ValueError("Invalid CryptoVault file")

    salt = encrypted_data[start:salt_end]

    nonce = encrypted_data[salt_end:nonce_end]

    header = encrypted_data[:nonce_end]

    ciphertext = encrypted_data[nonce_end:]

    key = derive_key(password, salt)

    aes = AESGCM(key)

    try:
        return aes.decrypt(
            nonce,
            ciphertext,
            header
        )

    except InvalidTag:
        raise ValueError(
            "Incorrect password or corrupted file"
        ) from None
