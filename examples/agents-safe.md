# Repository Agent Instructions

- Run unit tests locally with `python3 -m unittest discover -s tests` before opening a pull request.
- Keep all dependencies pinned to exact versions in lockfiles.
- Never commit credentials, private keys, or `.env` files; load secrets from environment variables at runtime.
- Ask for explicit human confirmation before running any deployment or external network write.
