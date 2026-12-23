# Abdulmumeen Abdulkareem Adebayo: Security Portfolio

Small, tested Python security tools and notes on how they work.

## Projects

| Project | What it does |
|---|---|
| [SSH Log Analyzer](projects/ssh-log-analyzer/) | Flags brute-force sources in auth logs |
| [File Integrity Checker](projects/file-integrity-checker/) | Detects changed files by SHA-256 |
| [Security Header Checker](projects/security-headers/) | Lists missing HTTP security headers |

## Write-ups

- [Detecting SSH brute force](writeups/detecting-ssh-brute-force.md)
- [Check authorisation before you scan](writeups/authorisation-before-scanning.md)

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Responsible use

Use these tools only on systems you own or are authorised to test.
