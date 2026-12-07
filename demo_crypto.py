
from encryption.encrypt import encrypt_data
from encryption.decrypt import decrypt_data

from getpass import getpass
from pathlib import Path
import hashlib


original = b"CryptoVault Confidential Test Document"

password = getpass("Enter encryption password: ")

encrypted = encrypt_data(original, password)

Path("encrypted_files").mkdir(exist_ok=True)
Path("decrypted_files").mkdir(exist_ok=True)

encrypted_path = Path("encrypted_files/demo.txt.enc")

with encrypted_path.open("xb") as file:
    file.write(encrypted)

print("\nEncryption Successful!")
print("Encrypted data:", encrypted.hex())

decrypt_password = getpass("\nEnter decryption password: ")

try:
    decrypted = decrypt_data(
        encrypted_path.read_bytes(),
        decrypt_password
    )

    output = Path("decrypted_files/demo.txt")

    with output.open("xb") as file:
        file.write(decrypted)

    print("\nDecryption Successful!")
    print("Original:", original.decode())
    print("Decrypted:", decrypted.decode())

    original_hash = hashlib.sha256(original).hexdigest()
    decrypted_hash = hashlib.sha256(decrypted).hexdigest()

    print("Original SHA-256:", original_hash)
    print("Decrypted SHA-256:", decrypted_hash)
    print("Integrity Verified:", original_hash == decrypted_hash)

except ValueError as error:
    print("Decryption Failed:", error)

