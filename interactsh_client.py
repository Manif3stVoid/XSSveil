"""
Minimal interact.sh (interactsh) client.

Implements the register/poll/deregister protocol and the RSA-OAEP + AES-CFB
decryption used by the public interact.sh servers (oast.fun / oast.pro / ...).

The correlation model that matters for this tool:
  - A session has a 20-char correlation id (the subdomain PREFIX).
  - interact.sh matches an interaction to a session by that 20-char prefix.
  - Everything AFTER the prefix (up to the full host label) is ours to choose.
    -> We stuff a per-field token there so even DNS-only callbacks
       (where the HTTP path/query is lost) still identify the input field.

Full host we hand out looks like:
    <20-char-correlation-id><field-token>.oast.fun
"""

import base64
import json
import random
import string
import uuid

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_CHARS = string.ascii_lowercase + string.digits


def _rand(n):
    return "".join(random.choice(_CHARS) for _ in range(n))


class InteractshClient:
    def __init__(self, server="oast.fun", token=""):
        self.server = server.rstrip("/")
        self.token = token  # optional auth token for self-hosted servers
        self.correlation_id = _rand(20)          # 20-char session prefix
        self.secret = str(uuid.uuid4())
        self._priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._registered = False

    # ---- public API ---------------------------------------------------

    @property
    def domain(self):
        """Base host for this session: <correlation_id>.<server>."""
        return f"{self.correlation_id}.{self.server}"

    def field_host(self, field_token):
        """Per-field callback host. field_token is embedded after the
        correlation prefix so it survives DNS-only interactions."""
        # keep it a single DNS label, lowercase, dns-safe
        safe = "".join(c for c in field_token.lower() if c in _CHARS)
        return f"{self.correlation_id}{safe}.{self.server}"

    def register(self):
        pub_pem = self._priv.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        body = {
            "public-key": base64.b64encode(pub_pem).decode(),
            "secret-key": self.secret,
            "correlation-id": self.correlation_id,
        }
        r = requests.post(
            f"https://{self.server}/register",
            json=body,
            headers=self._headers(),
            timeout=15,
        )
        r.raise_for_status()
        self._registered = True

    def poll(self):
        """Return a list of decoded interaction dicts (may be empty)."""
        r = requests.get(
            f"https://{self.server}/poll",
            params={"id": self.correlation_id, "secret": self.secret},
            headers=self._headers(),
            timeout=20,
        )
        r.raise_for_status()
        payload = r.json()
        data = payload.get("data") or []
        if not data:
            return []
        aes_key = self._decrypt_aes_key(payload["aes_key"])
        out = []
        for item in data:
            try:
                out.append(json.loads(self._decrypt(aes_key, item)))
            except Exception:
                continue
        return out

    def deregister(self):
        if not self._registered:
            return
        try:
            requests.post(
                f"https://{self.server}/deregister",
                json={"correlation-id": self.correlation_id, "secret-key": self.secret},
                headers=self._headers(),
                timeout=15,
            )
        except Exception:
            pass

    # ---- crypto / helpers --------------------------------------------

    def _headers(self):
        h = {"Content-Type": "application/json"}
        if self.token:
            h["Authorization"] = self.token
        return h

    def _decrypt_aes_key(self, b64_key):
        enc = base64.b64decode(b64_key)
        return self._priv.decrypt(
            enc,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    @staticmethod
    def _decrypt(aes_key, b64_data):
        raw = base64.b64decode(b64_data)
        iv, ct = raw[:16], raw[16:]
        cipher = Cipher(algorithms.AES(aes_key), modes.CFB(iv))
        dec = cipher.decryptor()
        return (dec.update(ct) + dec.finalize()).decode(errors="replace")
