# Security Policy

`isakmp` negotiates IPsec tunnels, handles VPN credentials and key material, and parses what gateways and anyone on
the path send. Security reports are welcome.

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

**Please do not open a public issue, discussion or pull request for a security vulnerability.**

Report it privately in one of these ways:

1. Preferred: [GitHub private vulnerability reporting](https://github.com/ancwrd1/isakmp/security/advisories/new).
2. Email: dmitry@pankratov.net, with `[isakmp security]` in the subject line.

Please include the affected version, the enabled features, the kind of gateway and login, steps to reproduce or the
affected code, and the impact you believe it has. Remove user names, addresses and anything secret from logs first.

## What to expect

The library is maintained by a single volunteer, so these are best effort:

* acknowledgement of the report within 7 days;
* an initial assessment within 14 days;
* a fix released as soon as practical, depending on severity and complexity.

Fixed vulnerabilities are disclosed through a GitHub security advisory and noted in the [changelog](CHANGELOG.md).
Reporters are credited unless they ask not to be. Please keep the details private until the fix is released or 90 days
have passed, whichever comes first; the deadline can be extended by agreement.

## Scope

Examples of issues that are in scope:

* a gateway accepted without the certificate check, pre-shared key or identity that the caller asked for;
* an on-path attacker who can decrypt, inject or replay traffic, or weaken the negotiated algorithms;
* passwords, keys or session cookies in logs, error messages or `Debug` output;
* panics, memory-safety bugs or excessive resource use caused by data from the network.

Out of scope:

* the consequences of turning certificate validation off;
* vulnerabilities in gateways, or in the protocols themselves;
* vulnerabilities in dependencies that do not affect this library.

Issues in the VPN client itself belong to [snx-rs](https://github.com/ancwrd1/snx-rs/security/policy).
