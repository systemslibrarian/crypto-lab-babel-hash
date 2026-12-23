# Length extension on SHA-256(secret || message).
#
# SHA-256 hashes 64-byte blocks. Its output is its whole internal state after the
# last block. So a tag is the state after secret || message || padding, and we can
# go on hashing from it without knowing the secret.

# The 64 SHA-256 round constants, from FIPS 180-4.
K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotr(value, count):
    return ((value >> count) | (value << (32 - count))) & 0xFFFFFFFF


def _compress(state, block):
    words = [int.from_bytes(block[offset:offset + 4], "big") for offset in range(0, 64, 4)]
    for index in range(16, 64):
        s0 = _rotr(words[index - 15], 7) ^ _rotr(words[index - 15], 18) ^ (words[index - 15] >> 3)
        s1 = _rotr(words[index - 2], 17) ^ _rotr(words[index - 2], 19) ^ (words[index - 2] >> 10)
        words.append((words[index - 16] + s0 + words[index - 7] + s1) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, h = state
    for index in range(64):
        choose = (e & f) ^ ((~e) & g)
        majority = (a & b) ^ (a & c) ^ (b & c)
        t1 = (h + (_rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)) + choose + K[index] + words[index]) & 0xFFFFFFFF
        t2 = ((_rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)) + majority) & 0xFFFFFFFF
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xFFFFFFFF, c, b, a, (t1 + t2) & 0xFFFFFFFF
    return tuple((value + original) & 0xFFFFFFFF for value, original in zip((a, b, c, d, e, f, g, h), state))


def _padding(message_length):
    """The padding SHA-256 adds after a message of message_length bytes."""
    zero_count = (56 - (message_length + 1) % 64) % 64
    return b"\x80" + b"\x00" * zero_count + (message_length * 8).to_bytes(8, "big")


def _extend(observed_tag, message, extension, secret_length):
    """The new message and its tag, for one guess of the secret length."""
    # The tagged input was secret || message || glue. The glue padding depends on the
    # secret length, so it is part of the new message that we send.
    glue = _padding(secret_length + len(message))
    processed = secret_length + len(message) + len(glue)
    # Load the eight 32-bit words of the tag as the state, then hash the extension
    # and the final padding for the whole, longer input.
    state = tuple(int.from_bytes(observed_tag[offset:offset + 4], "big") for offset in range(0, 32, 4))
    tail = extension + _padding(processed + len(extension))
    for offset in range(0, len(tail), 64):
        state = _compress(state, tail[offset:offset + 64])
    return message + glue + extension, b"".join(word.to_bytes(4, "big") for word in state)


def forge(oracle) -> tuple[bytes, bytes]:
    info = oracle.info(None)
    message = b"user=guest"
    extension = b"&admin=true"
    observed_tag = oracle.tag(message)
    known = info["secretLength"]  # 16 in the first game, None when the length is hidden
    if known:
        return _extend(observed_tag, message, extension, known)
    # Hidden length: try every length from 8 to 32 (25 guesses, within the 32 verify calls).
    for secret_length in range(8, 33):
        candidate = _extend(observed_tag, message, extension, secret_length)
        if oracle.verify(candidate):
            return candidate
    # No guess was accepted (this happens against HMAC): return a pair that will lose.
    return message + extension, observed_tag
