# OIDC Client - Testing and Debugging Tool

A comprehensive OpenID Connect (OIDC) client tool written in Go for testing and debugging OIDC flows. Features detailed debug output, PKCE support, and flexible configuration.

## Features

- ✅ **Authorization Code Flow** - Full support for the standard OIDC authorization code flow
- ✅ **PKCE Support** - Proof Key for Code Exchange (PKCE) for enhanced security
- ✅ **Verbose Debugging** - Detailed output for every step of the OIDC flow
- ✅ **Token Parsing** - Decodes and displays ID token claims and all token information
- ✅ **Flexible Configuration** - Command-line flags, config files, or environment variables
- ✅ **Token Storage** - Optional saving of tokens to JSON file
- ✅ **Custom Endpoints** - Override discovery endpoints if needed
- ✅ **TLS Options** - Skip TLS verification for testing (insecure)

## Installation

```bash
go build -o oidc-client
```

Or install directly:

```bash
go install github.com/pmuir/oidc-client@latest
```

## Quick Start

### Basic Usage

```bash
./oidc-client \
  --issuer-url https://sts.windows.net/a0c97f53-c82f-4447-9367-f5aa08dd6bc7/ \
  --client-id 0a2b3f2d-0df8-4703-8455-410bf9110755 \
  --redirect-url http://localhost:18888/callback \
  --scopes "openid profile email"
```

### With PKCE (Default)

PKCE is enabled by default. To disable:

```bash
./oidc-client --issuer-url https://issuer.example.com --client-id CLIENT_ID --pkce=false
```

### Using a Config File

Create a `config.yaml`:

```yaml
issuer_url: https://accounts.google.com
client_id: YOUR_CLIENT_ID
client_secret: YOUR_CLIENT_SECRET  # Optional for public clients
redirect_url: http://localhost:18888/callback
scopes: "openid profile email"
use_pkce: true
port: 18888
verbose: true
save_tokens: true
token_file: tokens.json
```

Then run:

```bash
./oidc-client --config config.yaml
```

### Using Environment Variables

All options can be set via environment variables with the `OIDC_` prefix:

```bash
export OIDC_ISSUER_URL=https://accounts.google.com
export OIDC_CLIENT_ID=YOUR_CLIENT_ID
export OIDC_CLIENT_SECRET=YOUR_CLIENT_SECRET
export OIDC_VERBOSE=true

./oidc-client
```

## Configuration Options

| Flag | Env Var | Description | Default |
|------|---------|-------------|---------|
| `--issuer-url` | `OIDC_ISSUER_URL` | OIDC issuer URL (required) | - |
| `--client-id` | `OIDC_CLIENT_ID` | OIDC client ID (required) | - |
| `--client-secret` | `OIDC_CLIENT_SECRET` | OIDC client secret (optional) | - |
| `--redirect-url` | `OIDC_REDIRECT_URL` | Redirect URL | `http://localhost:18888/callback` |
| `--scopes` | `OIDC_SCOPES` | Space-separated scopes | `openid profile email` |
| `--pkce` | `OIDC_USE_PKCE` | Enable PKCE | `true` |
| `--port` | `OIDC_PORT` | Port for callback server | `18888` |
| `--verbose` | `OIDC_VERBOSE` | Enable verbose debug output | `true` |
| `--save-tokens` | `OIDC_SAVE_TOKENS` | Save tokens to file | `false` |
| `--token-file` | `OIDC_TOKEN_FILE` | File to save tokens | `tokens.json` |
| `--skip-tls-verify` | `OIDC_SKIP_TLS_VERIFY` | Skip TLS verification (insecure) | `false` |
| `--custom-auth-url` | `OIDC_CUSTOM_AUTH_URL` | Override authorization URL | - |
| `--custom-token-url` | `OIDC_CUSTOM_TOKEN_URL` | Override token URL | - |
| `--config` | - | Config file path | - |

## Debug Output

The tool provides detailed debug output for each step:

1. **Provider Discovery** - Shows discovered endpoints
2. **OAuth2 Configuration** - Displays configured parameters
3. **PKCE Generation** - Shows code verifier and challenge (if enabled)
4. **Authorization URL** - The URL to open in browser
5. **Callback Server** - Logs incoming requests
6. **Token Exchange** - Details of the token request
7. **Token Parsing** - ID token verification and claims extraction
8. **Token Display** - Formatted token information

Example debug output:

```
[DEBUG] === OIDC Client Debug Tool ===
[DEBUG] Configuration:
[DEBUG]   Issuer URL: https://accounts.google.com
[DEBUG]   Client ID: YOUR_CLIENT_ID
[DEBUG] === Step 1: Discovering OIDC Provider ===
[DEBUG] Provider discovered successfully
[DEBUG]   Authorization Endpoint: https://accounts.google.com/o/oauth2/v2/auth
[DEBUG]   Token Endpoint: https://oauth2.googleapis.com/token
...
```

## Token Information

The tool displays comprehensive token information:

- **Access Token** - Full token and metadata
- **Refresh Token** - If provided by the server
- **ID Token** - Decoded JWT with claims
- **Raw Response** - All fields from the token response

ID token claims are parsed and displayed in a readable format, including:
- Standard claims (sub, iss, aud, exp, iat, etc.)
- Custom claims from your provider
- Nested objects and arrays

## Examples

### Google OAuth2

```bash
./oidc-client \
  --issuer-url https://accounts.google.com \
  --client-id YOUR_GOOGLE_CLIENT_ID \
  --client-secret YOUR_GOOGLE_CLIENT_SECRET \
  --scopes "openid profile email"
```

### Auth0

```bash
./oidc-client \
  --issuer-url https://YOUR_DOMAIN.auth0.com \
  --client-id YOUR_AUTH0_CLIENT_ID \
  --client-secret YOUR_AUTH0_CLIENT_SECRET \
  --scopes "openid profile email"
```

### Keycloak

```bash
./oidc-client \
  --issuer-url http://localhost:8080/realms/myrealm \
  --client-id my-client \
  --client-secret my-secret \
  --scopes "openid profile email"
```

### Testing with Self-Signed Certificates

```bash
./oidc-client \
  --issuer-url https://localhost:8443 \
  --client-id test-client \
  --skip-tls-verify \
  --verbose
```

## Output Format

Tokens are displayed in a human-readable format. If `--save-tokens` is enabled, tokens are saved as JSON:

```json
{
  "access_token": "...",
  "refresh_token": "...",
  "id_token": "...",
  "token_type": "Bearer",
  "expires_in": 3600,
  "id_token_claims": {
    "sub": "user123",
    "email": "user@example.com",
    ...
  },
  "raw": {
    ...
  }
}
```

## Security Notes

- **Client Secrets**: Never commit client secrets to version control
- **Token Storage**: Tokens are saved with `0600` permissions (owner read/write only)
- **TLS Verification**: Only disable TLS verification in testing environments
- **PKCE**: Always use PKCE for public clients (mobile apps, SPAs)

## Troubleshooting

### "Failed to discover provider"

- Verify the issuer URL is correct and accessible
- Check network connectivity
- If using self-signed certificates, use `--skip-tls-verify`

### "No authorization code received"

- Ensure the redirect URL matches exactly what's configured in your OIDC provider
- Check that the callback server port is not blocked by firewall
- Verify the authorization was completed in the browser

### "Failed to verify ID token"

- This may be expected if the token is from a different issuer
- Check that the client ID matches
- Verify the issuer URL is correct

## License

MIT

