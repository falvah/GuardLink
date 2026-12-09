import secrets
from threading import BoundedSemaphore

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from argon2.profiles import RFC_9106_LOW_MEMORY
from pydantic import SecretStr
from pydantic_core import PydanticCustomError

MIN_PASSWORD_LENGTH = 15
MAX_PASSWORD_LENGTH = 128

COMMON_PASSWORDS = {
    "0123456789012345",
    "123456789012345",
    "1234567890123456",
    "abcdefghijklmnop",
    "letmeinletmeinletmein",
    "passwordpassword",
    "password123456789",
    "qwertyuiopasdfgh",
    "qwertyuiopasdfghjkl",
}

_hasher = PasswordHasher.from_parameters(RFC_9106_LOW_MEMORY)
_dummy_hash = _hasher.hash(secrets.token_urlsafe(32))
# Limit concurrent 64 MiB Argon2 operations within each API process.
_hash_slots = BoundedSemaphore(2)


def validate_password_text(password: SecretStr) -> SecretStr:
    value = password.get_secret_value()
    if "\x00" in value or any(0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise PydanticCustomError("guardlink_validation", "Недопустимый символ в пароле.")
    return password


def validate_new_password(password: SecretStr, *, username: str, email: str) -> None:
    value = password.get_secret_value()
    if "\r" in value or "\n" in value:
        raise PydanticCustomError("guardlink_validation", "Пароль не должен содержать переносы строк.")
    candidate = value.strip().casefold()
    if len(set(candidate)) < 2 or candidate in COMMON_PASSWORDS:
        raise PydanticCustomError("guardlink_validation", "Этот пароль легко угадать. Придумайте другой.")
    if candidate in {username.casefold(), email.casefold(), email.split("@", 1)[0].casefold()}:
        raise PydanticCustomError("guardlink_validation", "Пароль должен отличаться от имени и почты.")


def hash_password(password: SecretStr) -> str:
    with _hash_slots:
        return _hasher.hash(password.get_secret_value())


def verify_password(password: SecretStr, password_hash: str | None) -> bool:
    encoded = _dummy_hash if password_hash is None else password_hash
    with _hash_slots:
        try:
            valid = _hasher.verify(encoded, password.get_secret_value())
        except (InvalidHashError, VerificationError):
            return False
    return valid and password_hash is not None


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)
