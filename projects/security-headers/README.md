# Security Header Checker

Sends one request to a URL and lists common security headers that are missing.

## Run

```bash
python3 headers.py https://your-site.example
```

Needs Python 3.8+ and no third-party packages. Use it only on sites you own or have permission to test.

## Limitations

- Checks that a header exists, not that its value is strong.
- Follows redirects and reports on the final response.
- `frame-ancestors` in a CSP can replace `X-Frame-Options`, so read that result in context.
