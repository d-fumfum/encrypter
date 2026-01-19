import base64
import hashlib
import hmac
import json
import os
import random as rand
import secrets
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# shift and mix
def shift_char(ch: str, k: int) -> str:
    if 'a' <= ch <= 'z':
        return chr((ord(ch) - ord('a') + k) % 26 + ord('a'))
    if 'A' <= ch <= 'Z':
        return chr((ord(ch) - ord('A') + k) % 26 + ord('A'))
    return ch

def mixed_char(a: str, b: str) -> str:
    if 'a' <= a <= 'z' and 'a' <= b <= 'z': 
        pos = ((ord(a) - ord('a') + 1) + (ord(b) - ord('a') + 1)) % 26
        if pos == 0:
            pos = 26
        return chr(ord('a') + pos - 1)
    if 'A' <= a <= 'Z' and 'A' <= b <= 'Z': 
        pos = ((ord(a) - ord('A') + 1) + (ord(b) - ord('A') + 1)) % 26
        if pos == 0:
            pos = 26
        return chr(ord('A') + pos - 1)
    return a 

def transform_text_1(prompt: str = "Text: ", seed_text: Optional[str] = None) -> str:
    s = seed_text if seed_text is not None else input(prompt)
    k = secrets.randbelow(25) + 1
    out = []
    for ch in s:
        if ch.isalpha():
            shifted = shift_char(ch, k)
            mixed = mixed_char(shifted, ch)
            out.append(ch)
            out.append(mixed)
            out.append(shifted)
        else:
            out.append(ch)
    return "".join(out)

# binary map 
BINARY_MAP = {
    "0": "a", "00": "e", "000": "i", "0000": "o",
    "1": "m", "11": "b", "111": "c", "1111": "u"
}

ENTROPY_BYTES = 64
HINT_RANGE = 1_000_000
AES_INFO_PREFIX = "great-wall::"

BASE_DIR = Path(__file__).resolve().parent
FINAL_FILE = BASE_DIR / "Final.txt"
AES_FILE = BASE_DIR / "AES.txt"
METADATA_FILE = BASE_DIR / "Metadata.txt"

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

ROTOR_SEQUENCE = [
    "EKMFLGDQVZNTOWYHXUSPAIBRCJ",
    "AJDKSIRUXBLHWTMCQGZNPYFVOE",
    "BDFHJLCPRTXVZNYEIWGAKMUSQO",
    "ESOVPZJAYQUIRHXLNFTGKDCMWB",
    "VZBRGITYUPSDNHLXAWMJQOFECK",
    "JPGVOUMFYQBENHZRDKASXLICTW",
]

REFLECTOR = "YRUHQSLDPXNGOKMIEBFZCWVJAT"

def rand_bin_group() -> str:
    bit = secrets.choice(["0", "1"])
    return bit * (secrets.randbelow(4) + 1)  # runs of same bit, length 1..4

def map_group(bits: str) -> str:
    # groups are single runs; direct lookup
    return BINARY_MAP.get(bits, "")

# one rinse: add groups at start, between, end; then map them
def embed_once_with_map(text: str) -> str:
    parts = []
    # start group
    parts.append(map_group(rand_bin_group()))
    # between and end
    for ch in text:
        parts.append(ch)
        parts.append(map_group(rand_bin_group()))
    return "".join(parts)

# 3 rinses
def transform_text_2(prompt: str = "Text: ") -> str:
    base = transform_text_1(prompt=prompt)   # eg "afe"
    result = base
    for _ in range(3):
        result = embed_once_with_map(result)
    print("Final:", result)
    return result

def _apply_rotor(ch: str, rotor: str, offset: int) -> str:
    idx = (ord(ch) - ord('A') + offset) % 26
    mapped = rotor[idx]
    return chr((ord(mapped) - ord('A') - offset) % 26 + ord('A'))

def _apply_inverse_rotor(ch: str, rotor: str, offset: int) -> str:
    idx = (ord(ch) - ord('A') + offset) % 26
    target = ALPHABET[idx]
    mapped_idx = rotor.index(target)
    return ALPHABET[(mapped_idx - offset) % 26]

def _step_rotors(positions: List[int]) -> None:
    carry = 1
    for idx in range(len(positions)):
        if not carry:
            break
        positions[idx] = (positions[idx] + 1) % 26
        carry = 1 if positions[idx] == 0 else 0

def rotor_pairs_encrypt(
    text: str,
    *,
    initial_positions: Optional[List[int]] = None
) -> Tuple[str, List[int]]:
    """
    passes text through three pairs of rotors (six total) with a reflector stage
    returns the encrypted text and the starting rotor positions needed to reproduce the run.
    """
    rotor_count = len(ROTOR_SEQUENCE)
    if initial_positions is not None and len(initial_positions) != rotor_count:
        raise ValueError(f"initial_positions must contain {rotor_count} entries")
    positions = (
        initial_positions[:] if initial_positions is not None
        else [secrets.randbelow(26) for _ in range(rotor_count)]
    )
    starting_positions = positions[:]
    result = []
    for ch in text:
        if ch.isalpha():
            letter = ch.upper()
            for idx, rotor in enumerate(ROTOR_SEQUENCE):
                letter = _apply_rotor(letter, rotor, positions[idx])
            letter = _apply_rotor(letter, REFLECTOR, 0)
            for idx, rotor in reversed(list(enumerate(ROTOR_SEQUENCE))):
                letter = _apply_inverse_rotor(letter, rotor, positions[idx])
            result.append(letter if ch.isupper() else letter.lower())
            _step_rotors(positions)
        else:
            result.append(ch)
    return "".join(result), starting_positions

def apply_rotors_and_scramble(
    text: str,
    scramble_seed: bytes,
    *,
    rotor_positions: Optional[List[int]] = None
) -> Tuple[str, List[int]]:
    """
    helper that runs the rotor network followed by a deterministic scramble driven by the SECRET Seed.
    """
    rotor_output, rotor_positions_used = rotor_pairs_encrypt(
        text, initial_positions=rotor_positions
    )
    scrambled = scramble_letters(rotor_output, seed=scramble_seed)
    return scrambled, rotor_positions_used

def _permutation_from_seed(length: int, seed: bytes) -> List[int]:
    if length == 0:
        return []
    seed_material = hashlib.sha512(seed).digest()
    seed_int = int.from_bytes(seed_material, "big")
    rng = rand.Random(seed_int)
    permutation = list(range(length))
    rng.shuffle(permutation)
    return permutation

def scramble_letters(
    text: str,
    *,
    seed: Optional[bytes] = None,
    capture_permutation: bool = False
):
    """
    permutes alphabetic characters while leaving punctuation untouched.
    when a seed is provided the permutation is deterministic, else falls back to RNG.
    """
    letter_positions = [idx for idx, ch in enumerate(text) if ch.isalpha()]
    letters = [text[idx] for idx in letter_positions]
    permutation = (
        _permutation_from_seed(len(letters), seed)
        if seed is not None else list(range(len(letters)))
    )
    if seed is None:
        rand.shuffle(permutation)
    shuffled_letters = [letters[idx] for idx in permutation]
    scrambled_chars = list(text)
    for pos, ch in zip(letter_positions, shuffled_letters):
        scrambled_chars[pos] = ch
    scrambled_text = "".join(scrambled_chars)
    if capture_permutation:
        return scrambled_text, permutation
    return scrambled_text

def descramble_letters(
    text: str,
    *,
    permutation: Optional[List[int]] = None,
    seed: Optional[bytes] = None
) -> str:
    """
    reconstructs the original ordering of alphabetic characters, using either an explicit permutation
    or the same seed material that produced it.
    """
    if permutation is None and seed is None:
        raise ValueError("Either permutation or seed must be provided to descramble.")
    letter_positions = [idx for idx, ch in enumerate(text) if ch.isalpha()]
    scrambled_letters = [text[idx] for idx in letter_positions]
    if permutation is None:
        permutation = _permutation_from_seed(len(scrambled_letters), seed)
    restored_letters = [""] * len(scrambled_letters)
    for idx, source in enumerate(permutation):
        restored_letters[source] = scrambled_letters[idx]
    chars = list(text)
    for pos, ch in zip(letter_positions, restored_letters):
        chars[pos] = ch
    return "".join(chars)

def generate_hint_token() -> int:
    return secrets.randbelow(HINT_RANGE)

def derive_aes_material(entropy: bytes, hint_token: int) -> Tuple[bytes, bytes]:
    hkdf = HKDF(
        algorithm=hashes.SHA512(),
        length=32 + 12,
        salt=None,
        info=f"{AES_INFO_PREFIX}{hint_token}".encode(),
    )
    material = hkdf.derive(entropy)
    return material[:32], material[32:]

def derive_scramble_seed(entropy: bytes) -> bytes:
    return hashlib.sha512(b"scramble-seed::" + entropy).digest()

def derive_rotor_positions(entropy: bytes) -> List[int]:
    seed_material = hashlib.sha256(b"rotor-positions::" + entropy).digest()
    rng = rand.Random(int.from_bytes(seed_material, "big"))
    return [rng.randint(0, 25) for _ in range(len(ROTOR_SEQUENCE))]

def derive_metadata_key(entropy: bytes) -> bytes:
    return hashlib.sha512(b"metadata-key::" + entropy).digest()

def write_section(path: Path, title: str, body: str) -> None:
    border = "=" * len(title)
    formatted = f"{border}\n{title}\n{border}\n{body.strip()}\n"
    path.write_text(formatted, encoding="utf-8")

def transform_text_3() -> str:
    """
    Extends the previous transform by running the six-rotor stage, making reversal far harder.
    """
    rinsed = transform_text_2()
    temp_seed = os.urandom(32)
    scrambled, rotor_positions = apply_rotors_and_scramble(rinsed, temp_seed)
    print("Rotor starting positions:", rotor_positions)
    print("Scramble seed hash:", hashlib.sha256(temp_seed).hexdigest())
    print("Scrambled Final:", scrambled)
    return scrambled

def great_wall_encrypt(prompt: str = "Text: ") -> Dict[str, object]:
    """
    Full pipeline: legacy transforms + rotor pairs + scrambling + AES-GCM derived directly from entropy.
    Returns a metadata bundle that a recipient would need to reproduce the process.
    """
    rinsed = transform_text_2(prompt=prompt)
    entropy = os.urandom(ENTROPY_BYTES)
    hint_token = generate_hint_token()
    scramble_seed = derive_scramble_seed(entropy)
    rotor_positions = derive_rotor_positions(entropy)
    scrambled, rotor_positions = apply_rotors_and_scramble(
        rinsed,
        scramble_seed,
        rotor_positions=rotor_positions,
    )
    key, nonce = derive_aes_material(entropy, hint_token)
    aesgcm = AESGCM(key)
    associated_data = f"{AES_INFO_PREFIX}{hint_token}".encode()
    ciphertext = aesgcm.encrypt(nonce, scrambled.encode("utf-8"), associated_data)
    aes_payload = {
        "ciphertext": base64.b64encode(ciphertext).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "associated_data": associated_data.decode(),
    }
    scrambled_letters = sum(1 for ch in scrambled if ch.isalpha())
    metadata_payload = {
        "entropy_b64": base64.b64encode(entropy).decode(),
        "entropy_sha256": hashlib.sha256(entropy).hexdigest(),
        "hint_token": hint_token,
        "rotor_positions": rotor_positions,
        "scramble_seed_hash": hashlib.sha256(scramble_seed).hexdigest(),
        "scrambled_letters": scrambled_letters,
        "aes": aes_payload,
    }
    signature_source = json.dumps(metadata_payload, sort_keys=True).encode()
    metadata_signature = hmac.new(
        derive_metadata_key(entropy), signature_source, hashlib.sha512
    ).hexdigest()
    metadata_bundle = {**metadata_payload, "metadata_signature": metadata_signature}
    final_body = "\n".join([
        "Plaintext after rotor + deterministic scramble:",
        scrambled,
        "",
        f"Rotor starting positions: {rotor_positions}",
        f"Scramble seed hash: {metadata_payload['scramble_seed_hash']}",
        f"Letters scrambled: {scrambled_letters}",
    ])
    write_section(FINAL_FILE, "Great Wall Final Layer", final_body)
    aes_body = "\n".join([
        f"Ciphertext (base64): {aes_payload['ciphertext']}",
        f"Nonce (base64): {aes_payload['nonce']}",
        f"Associated data: {aes_payload['associated_data']}",
    ])
    write_section(AES_FILE, "Great Wall AES-GCM", aes_body)
    metadata_body = json.dumps(metadata_bundle, indent=2)
    write_section(METADATA_FILE, "Great Wall Metadata", metadata_body)
    print(f"Wrote final layer to {FINAL_FILE}")
    print(f"Wrote AES data to {AES_FILE}")
    print(f"Wrote metadata to {METADATA_FILE}")
    return {
        "final_file": str(FINAL_FILE),
        "aes_file": str(AES_FILE),
        "metadata_file": str(METADATA_FILE),
    }

if __name__ == "__main__":
    great_wall_encrypt()
