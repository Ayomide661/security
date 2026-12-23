# File Integrity Checker

Detects files added, removed or modified in a directory by comparing SHA-256 hashes against a baseline.

## Run

```bash
python3 integrity.py baseline ./site baseline.json
python3 integrity.py check ./site baseline.json
```

Needs Python 3.8+ and no third-party packages. `check` exits with 1 if anything changed.

## Limitations

- An attacker who can edit the baseline can hide changes. Store it read-only or off the machine.
- Permissions, ownership and symlinks are not checked.
