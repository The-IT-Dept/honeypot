# Security policy

This program is attacked on purpose, all day. Two kinds of fault matter more than the rest, and we want to hear of them at once:

- **An escape.** Anything sent to the honeypot that runs a program, reads or writes a file outside the state directory, or reads memory it should not.
- **A relay.** Anything that makes the honeypot open a connection, send a datagram or deliver a message to somebody else, other than what `fetch` and the certificate authority are documented to do; or that makes it answer a forged datagram with a larger one.

These count as well:

- Attacker text that runs in the dashboard, or that drives a terminal through `report`, `sessions`, `replay` or `tail`.
- A way into the dashboard without the token, or from a web page in the operator's browser.
- A way for one source to stop the honeypot, or to use up its memory, disk or file descriptors, within the default limits.
- Bait that works: a credential in the pretend file system that is real somewhere.
- Anything in what `honeypot export -public` writes that comes from the pretend machine or its configuration, or that names the sensor.

Being recognised as a honeypot is not a security fault. It is a bug or a wish, and belongs in a public issue, unless the way to tell gives away the seed.

## Reporting

Report privately through GitHub: <https://github.com/The-IT-Dept/honeypot/security/advisories/new>. Say what you sent and what happened; the smallest input that does it is worth more than a long text. Please do not open a public issue, and please test against a copy of your own, not against a honeypot you came across.

You will have an answer within a week. A fix for an escape or a relay is released as soon as it exists, with credit to you if you want it.

## Versions

Fixes go to `main`. There is no release yet; once there are some, only the latest gets fixes.

## Checking a release

From the first release on, images are signed by the release workflow with cosign, and archives and images have build provenance on GitHub.

```sh
V=0.1.0   # the release to check
cosign verify ghcr.io/the-it-dept/honeypot:$V \
  --certificate-identity "https://github.com/The-IT-Dept/honeypot/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify "honeypot_${V}_linux_amd64.tar.gz" -R The-IT-Dept/honeypot
```
