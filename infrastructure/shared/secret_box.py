"""SecretBox port implemented with the server's Fernet key (core.crypto, data/secret.key)."""
from core import crypto


class FernetSecretBox:
    def encrypt(self, plain):
        return crypto.encrypt(plain)

    def decrypt(self, token):
        return crypto.decrypt(token)
