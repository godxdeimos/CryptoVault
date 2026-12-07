
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encryption.key_manager import (
    generate_salt,
    derive_key,
    NONCE_SIZE,
    MAGIC
)


def encrypt_data(data, password):
    salt = generate_salt()
    key = derive_key(password, salt)
    nonce = os.urandom(NONCE_SIZE)

    aes = AESGCM(key)

    header = MAGIC + salt + nonce

    ciphertext = aes.encrypt(
        nonce,
        data,
        header
    )

    return header + ciphertext
