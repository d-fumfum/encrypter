# Great Wall Encryption Mock

A single-file Python demo (`_Encryption.py`) that chains a few homebrew transforms, a rotor-style step, a letter scramble, and AES-GCM. It is **not** production crypto; it is meant to show metadata structure and output artifacts for a toy pipeline.

## How it works
- Expands the input with a shift/mix routine and random vowel/consonant padding.
- Runs six Enigma-like rotors with stepping.
- Scrambles only alphabetic characters using a permutation derived from entropy.
- Derives AES-GCM key/nonce via HKDF and writes ciphertext plus metadata to disk.

## Quick start
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python _Encryption.py
```

## Outputs
- `Final.txt` — plaintext after rotor + deterministic scramble (for demonstration).
- `AES.txt` — base64 ciphertext, nonce, and associated data.
- `Metadata.txt` — JSON bundle with entropy hash, hint token, rotor positions, scramble seed hash, and AES fields.

## Notes
- This mock intentionally persists metadata and the transformed plaintext; treat any run output as public.
- Uses only the `cryptography` package; everything else is from the standard library.
- If you want clean runs kept out of Git, the provided `.gitignore` excludes the generated text files and virtualenvs.
