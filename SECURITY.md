# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability, please:

1. **DO NOT** open a public issue
2. Email security concerns to: [your-email@example.com]
3. Include detailed information about the vulnerability
4. Allow time for a fix before public disclosure

## Security Best Practices

When using this tool:
- Never commit `config.py` with real API keys
- Use environment variables for sensitive data in production
- Rotate API keys regularly
- Only use on authorized targets
- Keep dependencies updated

## Known Limitations

- API keys stored in plaintext config file
- Consider using secret management tools for production use
