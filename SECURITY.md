# Security

This is a research prototype. It has not had an independent security audit, so do not rely on it to protect sensitive data.

## Report a problem

Please do not open a public issue for a vulnerability. Use **Report a vulnerability** on the [Security tab](https://github.com/shenming1115/Secure-Chunk-Transfer/security) to send a private report. Include the version or commit, the steps to reproduce it and what an attacker could gain.

Only the latest release is maintained.

## Trust boundary

The coordinator, the receivers and the manifest key are trusted. Agents are not. Compromise of a trusted part, collusion among all agents and large-scale denial of service are outside the design. [docs/security-boundaries.md](docs/security-boundaries.md) has the details.

`dev-secret` and the `CHANGE_…` passwords in the examples are public placeholders.
