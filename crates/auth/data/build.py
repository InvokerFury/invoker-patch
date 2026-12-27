"""Build common.bin from a list of passwords, the most used first."""

import hashlib, pathlib, sys

COUNT, MIN_LENGTH, BYTES = 20_000, 12, 5

seen = dict.fromkeys(
    p.lower()
    for p in pathlib.Path(sys.argv[1]).read_text("utf-8", "ignore").splitlines()
    if len(p) >= MIN_LENGTH
)
hashes = sorted({hashlib.sha256(p.encode()).digest()[:BYTES] for p in list(seen)[:COUNT]})
pathlib.Path(__file__).with_name("common.bin").write_bytes(b"".join(hashes))
print(len(hashes), "passwords")
