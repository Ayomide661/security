# Detecting SSH Brute Force in Auth Logs

## The problem

An internet-facing SSH server receives repeated password guesses. The failures are noise until one succeeds.

## What to look for

1. Many `Failed password` lines from one source address.
2. Attempts across several usernames.
3. An `Accepted` line from the same address afterwards. Investigate this first.

## A detail that matters

The username in a log line is chosen by the client. A name containing `from 192.0.2.1 port 1` can trick a loose pattern into blaming the wrong address. The analyzer's pattern takes the last `from <ip> port <n>`, and a test covers this case.

## What this misses

Guessing spread across many addresses, or slowly over long periods, needs grouping by username and time.

## Defences

- Use key-based login and set `PasswordAuthentication no`.
- Set `PermitRootLogin no`.
- Rate-limit with a tool such as fail2ban.
- Restrict SSH to a VPN or known addresses where possible.

## Reproduce

Run the [analyzer](../projects/ssh-log-analyzer/) on its synthetic sample log.
