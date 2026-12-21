# Infrastructure

This directory holds deployment and infrastructure assets for BLACKTRACE (for example: reverse-proxy config, IaC, environment manifests, monitoring, and production deployment notes).

## Notes

- The local development Docker Compose file lives at the repository root: `docker-compose.yml`.
- Do not store secrets here. Use environment variables or a secrets manager and keep `.env.example` at the root updated with non-sensitive placeholders.
- Production/deployment artifacts added here should preserve BLACKTRACE hard rules: tenant isolation, real-vs-simulated data labeling (`is_simulated=true`, `source='simulator'`), and least-privilege configuration.