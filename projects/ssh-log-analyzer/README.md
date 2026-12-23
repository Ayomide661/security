# SSH Log Analyzer

Flags IP addresses with repeated failed SSH logins, and highlights any that later logged in successfully.

## Run

```bash
python3 analyzer.py sample_auth.log
python3 analyzer.py /var/log/auth.log --threshold 10
```

Needs Python 3.8+ and no third-party packages. Exit code is 1 when something is flagged.

## Output on the sample (synthetic data)

```
203.0.113.7: 5 failures, users=['admin', 'deploy', 'root', 'test'] ** LOGIN SUCCEEDED AFTER FAILURES **
```

## Limitations

- Counts the whole file, with no time window.
- Only reads OpenSSH "Failed password" and "Accepted" lines.
- A flagged IP is a lead to investigate, not proof of compromise.
