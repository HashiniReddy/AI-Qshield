# Security Policy

AI-QShield is a learning and research project under active development. It is
not ready to be the only protection against malicious QR codes.

## Reporting a vulnerability

Please do not post exploit details in a public issue. Use GitHub's
**Security → Report a vulnerability** option if it is available. Otherwise, open
an issue asking for a private contact channel, without technical details.

## Safe use

- Keep API keys in `.env`, which Git ignores. Never commit them.
- Redirect analysis contacts the decoded URL from your machine. Run it only in
  an isolated environment when examining suspicious codes.
- Reputation lookup sends the hostname to VirusTotal.
