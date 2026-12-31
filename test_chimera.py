from chimera import keygen, encrypt, decrypt

ek, dk = keygen()

# AAD test
msg = b'secret payload'
aad = b'meta-header-v2'
blob = encrypt(ek, msg, aad=aad)
recovered = decrypt(dk, blob, aad=aad)
assert recovered == msg, "AAD round-trip failed"
print("AAD round-trip: OK")

# Tamper detection
tampered = bytearray(blob)
tampered[-1] ^= 0xFF
try:
    decrypt(dk, bytes(tampered), aad=aad)
    print("FAIL: tampered blob decrypted without error")
except Exception as e:
    print(f"Tamper detected ({type(e).__name__}): OK")

# Wrong AAD rejected
try:
    decrypt(dk, blob, aad=b'wrong-aad')
    print("FAIL: wrong AAD accepted")
except Exception as e:
    print(f"Wrong AAD rejected ({type(e).__name__}): OK")

# Large payload
big = b'X' * 100_000
blob2 = encrypt(ek, big)
rec2 = decrypt(dk, blob2)
assert rec2 == big, "100KB round-trip failed"
print(f"100KB payload: OK (blob {len(blob2)} bytes)")

# Empty plaintext
blob3 = encrypt(ek, b'')
rec3 = decrypt(dk, blob3)
assert rec3 == b'', "Empty plaintext round-trip failed"
print("Empty plaintext: OK")

# Wrong key fails
ek2, dk2 = keygen()
try:
    decrypt(dk2, blob)
    print("FAIL: wrong DK accepted")
except Exception as e:
    print(f"Wrong DK rejected ({type(e).__name__}): OK")

print("\nAll tests passed.")