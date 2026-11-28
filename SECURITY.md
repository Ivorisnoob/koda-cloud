# Security policy

Koda Cloud exists to keep people's data private, so security reports matter more here than anywhere else in the Koda family.

## Status

Koda Cloud is **not ready for real use yet**, and no Koda app connects to it. There are no supported releases; reports are taken against the `main` branch. Known open questions in the design are listed in [docs/security.md](docs/security.md) - reviews of them are welcome as ordinary issues or discussions.

## Reporting a vulnerability

Please **do not open a public issue** for a vulnerability in the code or a flaw in the cryptographic design that is not already listed as open.

Report it privately through GitHub: the repository's **Security** tab, then **Report a vulnerability**. Include what you found, how to reproduce it, and what an attacker could do with it.

You can expect an acknowledgement within a week. Once a fix is ready, it is published with an advisory, and you are credited unless you would rather not be.

## Scope

In scope:
- the server in `server/`, the wire schema in `proto/`, and the protocol in `spec/` and `docs/`;
- anything that would let the server, or someone who controls it, read data, add a device, impersonate a device or a friend, or learn more than [docs/security.md](docs/security.md) says it may.

Out of scope:
- servers run by other people (report to their operator);
- the Koda apps themselves, which have their own repositories;
- denial of service by sheer volume against a server you do not run.
