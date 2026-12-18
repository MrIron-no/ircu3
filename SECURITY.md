# Security policy

## Supported versions

Only the latest release receives security fixes. ircu3 is pre-release software and is not hardened for untrusted
networks (see [Status](README.md#status)).

## Reporting a vulnerability

Please report vulnerabilities privately, not in a public issue or pull request.

Use GitHub's private vulnerability reporting: open the repository's **Security** tab, choose **Report a
vulnerability**, or go to <https://github.com/MrIron-no/ircu3/security/advisories/new>.

Please include:

- the version or commit, the platform (OS and kernel) and how the server is configured (`node.toml`,
  `network.toml`, with secrets removed);
- what an attacker needs (a client connection, a mesh member, a P10 peer, an admin token, ...) and what they gain;
- steps to reproduce, ideally a transcript of the IRC session or mesh frames, or a failing test;
- any logs, and your assessment of the severity.

You will get an acknowledgement, and an update when the report has been triaged. Please give us time to ship a fix
before you disclose the problem publicly; we credit reporters in the release notes unless you prefer otherwise.

## Scope

In scope: the `ircd` and `ircu3-gateway` binaries, the mesh protocol, the admin API, the configuration handling and the
hot-reload handover. Weaknesses that only matter on a development network (the harness, `test-control` builds, the
test credentials in [docs/testing.md](docs/testing.md)) are not vulnerabilities.
