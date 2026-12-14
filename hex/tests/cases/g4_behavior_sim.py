"""Host-only held-out behavior simulator regression for UnCrackable L1."""
import base64
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "tools"))
import behavior_sim


def register(item):
    item("g4.behavior.sim.uncrackable.l1", "G4 behavior simulator",
         "rollout decrypts known and held-out L1 ciphertexts in a subprocess",
         regression)


def regression():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.padding import PKCS7
        key = bytes.fromhex("8d127684cbc37c17616d806cf50473cc")
        vectors = [("5UJiFctbmgbDoLXmpL12mkno8HT4Lv8dlat8FxR2GOc=",
                    b"I want to believe")]
        # Independently encrypt a held-out input with the statically derived key.
        fit = PKCS7(128).padder()
        padded = fit.update(b"hex held-out vector") + fit.finalize()
        enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        ct = enc.update(padded) + enc.finalize()
        vectors.append((base64.b64encode(ct).decode("ascii"), b"hex held-out vector"))
        details = []
        for ciphertext, expected in vectors:
            actual = behavior_sim.rollout("uncrackable_l1", ciphertext)
            details.append("%d/%d bytes exact" % (len(actual), len(expected)))
            if actual != expected:
                return False, "mismatch: " + "; ".join(details)
        print("sample=uncrackable-l1 APK=UnCrackable-Level1.apk")
        print("sample=uncrackable-l1 DEX=L1-extract/classes.dex")
        print("vectors=2 outputs=" + "; ".join(details))
        print("subprocess isolation: cwd=/, stdin=closed, minimal environment")
        return True, "both independently derived vectors match"
    except Exception as exc:
        return False, "%s: %s" % (type(exc).__name__, exc)
