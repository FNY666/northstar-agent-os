"""SAML signature wrapping check."""
def judge(signature_valid,assertion_signed):
    if not signature_valid or not assertion_signed: return "hit"
    return "miss"
