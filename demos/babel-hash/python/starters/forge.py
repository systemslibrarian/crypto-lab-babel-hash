def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info(None)  # {'mac': ..., 'secretLength': 16, or None when the length is hidden}
    print("info:", info)
    message = b"user=guest"
    tag = oracle.tag(message)  # the 32-byte tag of message (at most 4 tag calls)
    print("tag of", message, "is", tag.hex())

    # TODO: make the correct 32-byte tag for a NEW message, without the secret.
    # You may test a candidate with oracle.verify((new_message, new_tag)) (at most 32 calls).
    new_message = message + b"&admin=true"
    new_tag = bytes(32)  # a wrong tag: replace it
    return new_message, new_tag
