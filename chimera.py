"""
Chimera — Hybrid post-quantum cipher: ML-KEM (Kyber-768) + HKDF-SHA256 + ChaCha20-Poly1305.

Named for the mythological hybrid creature (lion, goat, serpent), because this cipher is a hybrid construction
of three cryptographic primitives working together.

Construction:
  1. ML-KEM-768 key encapsulation produces a 32-byte shared secret + 1088-byte ciphertext (post-quantum).
  2. HKDF-SHA256 derives a 32-byte symmetric key from the shared secret, with domain separation.
  3. ChaCha20-Poly1305 encrypts and authenticates plaintext using the derived key + random 12-byte nonce.

Wire format (single blob):
  [4 bytes: ML-KEM ciphertext length, little-endian] [ML-KEM ciphertext] [12-byte nonce] [ChaCha20-Poly1305 ciphertext+tag]

Usage:
  from chimera import encrypt, decrypt, keygen

  ek, dk = keygen()
  blob = encrypt(ek, b"secret message")
  plaintext = decrypt(dk, blob)
"""

import os
import struct
from mlkem import ML_KEM
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# Domain separation tag — change this to derive a completely different key from the same shared secret.
DOMAIN = b"mira-hybrid-cipher-v2"

# ML-KEM-768: 192-bit security, 32-byte shared secret, 1088-byte ciphertext.
_kem = ML_KEM()


def keygen():
    """Generate an ML-KEM-768 keypair. Returns (encaps_key_bytes, decaps_key_bytes)."""
    ek, dk = _kem.key_gen()
    return bytes(ek), bytes(dk)


def encrypt(encaps_key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """
    Encrypt plaintext using hybrid PQC construction.

    Args:
        encaps_key: ML-KEM encapsulation key (1184 bytes for ML-KEM-768).
        plaintext: Data to encrypt.
        aad: Additional authenticated data (not encrypted, but authenticated).

    Returns:
        Wire-format blob: [4B kem_ct_len][ML-KEM ct][12B nonce][ChaCha20-Poly1305 ct+tag]
    """
    # Step 1: ML-KEM encapsulation → post-quantum shared secret + ciphertext.
    ek = _deserialize_ek(encaps_key)
    kem_secret, kem_ct = _kem.encaps(ek)
    kem_ct_bytes = bytes(kem_ct)

    # Step 2: HKDF-SHA256 key derivation with domain separation.
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=DOMAIN,
    )
    sym_key = hkdf.derive(bytes(kem_secret))

    # Step 3: ChaCha20-Poly1305 encryption.
    nonce = os.urandom(12)
    cipher = ChaCha20Poly1305(sym_key)
    ct = cipher.encrypt(nonce, plaintext, aad if aad else None)

    # Pack wire format.
    return struct.pack("<I", len(kem_ct_bytes)) + kem_ct_bytes + nonce + ct


def decrypt(decaps_key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """
    Decrypt a wire-format blob.

    Args:
        decaps_key: ML-KEM decapsulation key (2400 bytes for ML-KEM-768).
        blob: Wire-format blob from encrypt().
        aad: Additional authenticated data (must match what was used in encrypt).

    Returns:
        Decrypted plaintext.
    """
    # Unpack wire format.
    kem_ct_len = struct.unpack("<I", blob[:4])[0]
    kem_ct = blob[4:4 + kem_ct_len]
    nonce = blob[4 + kem_ct_len:4 + kem_ct_len + 12]
    ct = blob[4 + kem_ct_len + 12:]

    # Step 1: ML-KEM decapsulation → post-quantum shared secret.
    dk = _deserialize_dk(decaps_key)
    kem_secret = _kem.decaps(dk, kem_ct)

    # Step 2: HKDF-SHA256 key derivation (same as encrypt).
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=DOMAIN,
    )
    sym_key = hkdf.derive(bytes(kem_secret))

    # Step 3: ChaCha20-Poly1305 decryption.
    cipher = ChaCha20Poly1305(sym_key)
    return cipher.decrypt(nonce, ct, aad if aad else None)


def _deserialize_ek(raw: bytes):
    """Reconstruct EncapsKey from raw bytes."""
    from mlkem import EncapsKey
    return EncapsKey.from_bytes(raw)


def _deserialize_dk(raw: bytes):
    """Reconstruct DecapsKey from raw bytes."""
    from mlkem import DecapsKey
    return DecapsKey.from_bytes(raw)


# --- CLI ---

if __name__ == "__main__":
    import sys

    def usage():
        print("Usage:")
        print("  python cipher.py keygen          → prints ek and dk as hex")
        print("  python cipher.py enc <ek_hex> <message>")
        print("  python cipher.py dec <dk_hex> <blob_hex>")
        sys.exit(1)

    if len(sys.argv) < 2:
        usage()

    cmd = sys.argv[1]

    if cmd == "keygen":
        ek, dk = keygen()
        print(f"EK: {ek.hex()}")
        print(f"DK: {dk.hex()}")

    elif cmd == "enc":
        if len(sys.argv) < 3:
            usage()
        ek_hex = sys.argv[2]
        message = " ".join(sys.argv[3:]) if len(sys.argv) > 3 else "hello"
        ek = bytes.fromhex(ek_hex)
        blob = encrypt(ek, message.encode())
        print(blob.hex())

    elif cmd == "dec":
        if len(sys.argv) < 3:
            usage()
        dk_hex = sys.argv[2]
        blob_hex = sys.argv[3] if len(sys.argv) > 3 else input("Blob hex: ")
        dk = bytes.fromhex(dk_hex)
        blob = bytes.fromhex(blob_hex)
        plaintext = decrypt(dk, blob)
        print(plaintext.decode())

    else:
        usage()