# Security Policy

## Supported Versions

Security updates are applied to the current release line and active prerelease line:

| Version | Supported |
| ------- | --------- |
| `2.0.0-beta` | Yes |
| `1.12.x` | Security fixes as needed until `2.0.0` GA |
| `< 1.12` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or discussions.

Instead, please report them privately using [GitHub Security Advisories](https://github.com/balansse/homebridge-vivint/security/advisories/new) (click **Security → Advisories → Report a vulnerability** on this repository).

## Protecting Your Credentials in Bug Reports

When opening regular issues or sharing debug logs:

- Never post your Vivint password, 2FA code, or `refreshToken`.
- If you enable `showCameraConfig`, note that it logs RTSP URLs containing your Vivint panel login and password — treat that output as sensitive, never paste it into public issues, and disable `showCameraConfig` once you are done.
