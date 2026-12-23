# Check Authorisation Before You Scan

A vulnerability disclosure policy is not automatically permission to run scans. Some only describe how to report what you found. Read the scope and the permitted testing methods.

## Before touching a target

- [ ] I own it, or I have written permission, or it is a practice platform.
- [ ] The host is in scope, including where it actually resolves (CDNs belong to someone else).
- [ ] The technique and scan rate are allowed.

## Places to practise

- `scanme.nmap.org`: Nmap's test host, for light scanning.
- Hack The Box and TryHackMe labs, within their rules.
- Virtual machines on your own computer.

## A gentle first scan

```bash
nmap -sV -T3 scanme.nmap.org
```

An open port is a starting point for questions, not a vulnerability by itself.
