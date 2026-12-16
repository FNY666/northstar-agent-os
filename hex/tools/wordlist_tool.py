#!/usr/bin/env python3
"""HEX -- WORDLIST: built-in starter dictionary + hash cracking.

Range-gap slice 26 (2026-12-16): MD5 challenges had no wordlist.
Ships a small built-in starter list (common passwords/patterns),
accepts external wordlist files, cracks md5/sha1/sha256 by lookup,
and reports misses honestly instead of guessing.
"""
import hashlib
import json
import sys

STARTER = [
    "password", "123456", "12345678", "qwerty", "abc123", "letmein",
    "admin", "root", "flag", "ctf", "picoctf", "secret", "test",
    "welcome", "monkey", "dragon", "football", "iloveyou", "sunshine",
    "master", "shadow", "superman", "trustno1", "starwars", "whatever",
    "freedom", "hello", "world", "hex", "northstar", "changeme",
    "passw0rd", "p@ssw0rd", "123456789", "12345", "123123", "111111",
    "000000", "654321", "charlie", "aa123456", "donald", "password1",
]


def candidates(extra_files=()):
    seen = set()
    for word in STARTER:
        if word not in seen:
            seen.add(word)
            yield word
    for path in extra_files:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                word = line.strip()
                if word and word not in seen:
                    seen.add(word)
                    yield word


def crack(digest, algo="md5", extra_files=()):
    digest = digest.strip().lower()
    tried = 0
    for word in candidates(extra_files):
        tried += 1
        if hashlib.new(algo, word.encode()).hexdigest() == digest:
            return {"found": True, "plaintext": word, "tried": tried}
    return {"found": False, "tried": tried}


def main(argv):
    if len(argv) < 2:
        print("usage: wordlist_tool.py DIGEST [algo] [wordlist...]",
              file=sys.stderr)
        return 2
    algo = argv[2] if len(argv) > 2 else "md5"
    print(json.dumps(crack(argv[1], algo, argv[3:]), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
