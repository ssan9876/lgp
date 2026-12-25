# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security problem.

Report it privately through GitHub's private vulnerability reporting: open the
[Security tab](https://github.com/ssan9876/lgp/security) of this repository and choose
**Report a vulnerability**. Include what you found, how to reproduce it (distribution,
`lgp --version`, the GPO settings involved) and what an attacker gains.

You will get an answer as soon as the report has been read. Once a fix is released the
advisory is published, crediting you unless you prefer otherwise.

## Supported versions

Only the latest release gets security fixes; there are no long-term support branches. From
1.0, a 1.x release keeps what [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) lists, so
upgrading to get a fix breaks nothing listed there.

## Threat model

* **lgp runs as root.** The service and `lgp update` write system configuration (sshd,
  sudo, PAM, SSSD, nftables, systemd units, ...) and run GPO scripts. A bug that lets
  untrusted input reach those is a vulnerability.
* **GPO contents are trusted input from domain administrators.** Anyone who can write a
  GPO linked to a computer can already run code on it as root (startup scripts exist for
  exactly that), just as on Windows. Write access to SYSVOL and to the GPO objects in AD
  is the trust boundary; protect it the way you protect it for Windows clients.
* Things that *are* in scope even so: a GPO value escaping its validation (for example
  into a shell or a path outside the place it belongs), a non-admin domain user or
  another computer influencing what lgp applies, secrets leaking to SYSVOL or to logs,
  tampering with lgp's local state or cache by an unprivileged local user, and policy
  removal ("no tattooing") failing in a way that leaves a system less secure.
* SYSVOL is readable by every authenticated user: never put secrets in GPOs.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#security-notes) for the safeguards lgp
already has.
