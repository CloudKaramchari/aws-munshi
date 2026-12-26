"""Storage for secrets: AWS secret access keys, AI model keys and the mail password.

They are kept encrypted (see vault.py) in their own collection, never in the main ones, and are never returned by the API.
"""
from __future__ import annotations

from . import db as dbmod
from . import vault

SECRETS_COLLECTION = "connection_secrets"


class CredentialStoreError(RuntimeError):
    pass


def put(secret_id: str, secret: dict) -> None:
    try:
        value = vault.encrypt(secret)
    except vault.VaultError as exc:
        raise CredentialStoreError(str(exc)) from exc
    dbmod.get_db()[SECRETS_COLLECTION].replace_one({"_id": secret_id}, {"_id": secret_id, "encrypted": value}, upsert=True)


def get(secret_id: str) -> dict | None:
    doc = dbmod.get_db()[SECRETS_COLLECTION].find_one({"_id": secret_id})
    if not doc:
        return None
    try:
        return vault.decrypt(doc["encrypted"])
    except vault.VaultError as exc:
        raise CredentialStoreError(str(exc)) from exc


def delete(secret_id: str) -> None:
    dbmod.get_db()[SECRETS_COLLECTION].delete_one({"_id": secret_id})
