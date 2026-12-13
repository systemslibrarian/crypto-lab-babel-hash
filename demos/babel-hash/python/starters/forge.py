def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info(None)
    message = b"user=guest"
    observed_tag = oracle.tag(message)
    # TODO: use only the advertised mode, length, tag and verifier budget.
    _ = info, observed_tag
    return b"user=admin", bytes(32)
