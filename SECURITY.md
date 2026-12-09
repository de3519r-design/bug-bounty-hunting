# Security policy

## Authorised testing only

This framework is for research on assets you are explicitly authorised to
test (a bug-bounty program's published scope, or your own systems). The
policy gate (default deny) exists to enforce that; do not circumvent it.

## Hard prohibitions

No DoS/stress testing, brute force or password spraying, accessing other
users' data, extracting sensitive data, using found secrets to log in,
out-of-scope testing, MFA/CAPTCHA/auth bypass, or modifying production
data. If a response contains a third party's data: stop, do not store it,
and follow the program's disclosure rules.

## Credential handling

No credentials belong in this repository, its configs, or its logs. The
logging and evidence layers redact secret-shaped material before writing.
Found a secret in this repo? Open an issue without pasting the value, and
rotate it.

## Reporting a problem with the framework itself

Use the GitHub issue templates. Do not file target-program vulnerabilities
here — those go to the program, submitted by the researcher personally.
