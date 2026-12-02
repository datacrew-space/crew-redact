"""Fake secret-shaped values for tests, assembled at runtime.

Nothing here is a real credential. Each value is built from pieces, so no secret scanner has a
literal to flag, and every random run comes from a seeded generator, so a failure repeats.
Python 3.8 compatible (no ``randbytes``).
"""

import base64
import random
import string

ALNUM = string.ascii_letters + string.digits


def join(*parts: str) -> str:
    """Join the pieces of a secret-shaped fixture at runtime."""
    return "".join(parts)


def rng(seed: int) -> random.Random:
    return random.Random(seed)


def hex_run(r: random.Random, n: int) -> str:
    return "".join(r.choice("0123456789abcdef") for _ in range(n))


def alnum_run(r: random.Random, n: int) -> str:
    return "".join(r.choice(ALNUM) for _ in range(n))


def letters_run(r: random.Random, n: int) -> str:
    return "".join(r.choice(string.ascii_letters) for _ in range(n))


def random_bytes(r: random.Random, n: int) -> bytes:
    return bytes(r.getrandbits(8) for _ in range(n))


def b64(r: random.Random, n: int, pad: bool = False) -> str:
    text = base64.b64encode(random_bytes(r, n * 2)).decode().rstrip("=")[:n]
    return text + "=" * (-len(text) % 4) if pad else text


def b64url(r: random.Random, n: int, pad: bool = False) -> str:
    text = base64.urlsafe_b64encode(random_bytes(r, n * 2)).decode().rstrip("=")[:n]
    return text + "=" * (-len(text) % 4) if pad else text


# One fake value per named kind. The alphanumeric tail is a fixed, obviously made-up run.
_TAIL = join("Ab3dE6gH9jK2mN5p", "Q8sT1vW4yZ7bC0eF")  # 32 mixed-case/digit chars

HITS = {
    "aws_access_key": join("AK", "IA", "ABCDEFGHIJKLMNOP"),
    "anthropic_api_key": join("sk", "-ant-", "fake01-", _TAIL),
    "openai_api_key": join("sk", "-fake-", _TAIL),
    "github_token": join("gh", "p_", _TAIL, "abcd"),
    "slack_token": join(
        "xo", "xb-", "111111111111-", "222222222222-", "FakeFakeFakeFakeFake"
    ),
    "slack_webhook": join(
        "https://hooks.",
        "slack.com/services/",
        "T0FAKE000/",
        "B0FAKE000/",
        "FakeFakeFakeFakeFake",
    ),
    "stripe_key": join("sk", "_live_", "FakeFakeFakeFakeFakeFake00"),
    "discord_bot_token": join(
        "MT",
        "AxMjM0NTY3ODkw",
        "MTIzNDU2Nz",
        ".",
        "GaBcDe",
        ".",
        "fakefakefakefakefakefakefake1",
    ),
    "jwt": join(
        "ey", "JfakeHeader123", ".", "ey", "JfakePayload456", ".", "fakeSignature789"
    ),
    "bearer_token": join("Bearer ", "opaque.token.value.xyz"),
    "private_key": join(
        "-----BEGIN ",
        "RSA PRIVATE",
        " KEY-----\n",
        "FAKEFAKEFAKEFAKE\nlinetwo\n",
        "-----END ",
        "RSA PRIVATE",
        " KEY-----",
    ),
}
