package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
	"golang.org/x/oauth2"
)

var (
	version = "dev"
	commit  = "unknown"
	date    = "unknown"
)

type Config struct {
	IssuerURL      string `mapstructure:"issuer_url"`
	ClientID       string `mapstructure:"client_id"`
	ClientSecret   string `mapstructure:"client_secret"`
	RedirectURL    string `mapstructure:"redirect_url"`
	Scopes         string `mapstructure:"scopes"`
	UsePKCE        bool   `mapstructure:"use_pkce"`
	Port           int    `mapstructure:"port"`
	Verbose        bool   `mapstructure:"verbose"`
	SaveTokens     bool   `mapstructure:"save_tokens"`
	TokenFile      string `mapstructure:"token_file"`
	SkipTLSVerify  bool   `mapstructure:"skip_tls_verify"`
	CustomAuthURL  string `mapstructure:"custom_auth_url"`
	CustomTokenURL string `mapstructure:"custom_token_url"`
}

type TokenInfo struct {
	AccessToken   string                 `json:"access_token"`
	RefreshToken  string                 `json:"refresh_token,omitempty"`
	IDToken       string                 `json:"id_token,omitempty"`
	TokenType     string                 `json:"token_type"`
	ExpiresIn     int64                  `json:"expires_in"`
	Raw           map[string]interface{} `json:"raw,omitempty"`
	IDTokenClaims map[string]interface{} `json:"id_token_claims,omitempty"`
}

// headerTransport wraps an http.RoundTripper and adds custom headers
type headerTransport struct {
	base    http.RoundTripper
	headers http.Header
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Clone the request to avoid modifying the original
	req = req.Clone(req.Context())

	// Add custom headers
	for key, values := range t.headers {
		for _, value := range values {
			req.Header.Add(key, value)
		}
	}

	return t.base.RoundTrip(req)
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

var rootCmd = &cobra.Command{
	Use:   "oidc-client",
	Short: "OIDC client for testing and debugging",
	Long: `A comprehensive OIDC client tool for testing and debugging OpenID Connect flows.
Supports PKCE and authorization code flow with detailed debug output.`,
	RunE: runClient,
}

var cfg Config

func init() {
	cobra.OnInitialize(initConfig)

	rootCmd.PersistentFlags().String("issuer-url", "", "OIDC issuer URL (required)")
	rootCmd.PersistentFlags().String("client-id", "", "OIDC client ID (required)")
	rootCmd.PersistentFlags().String("client-secret", "", "OIDC client secret (optional for public clients)")
	rootCmd.PersistentFlags().String("redirect-url", "", "Redirect URL (auto-detected if not specified)")
	rootCmd.PersistentFlags().String("scopes", "openid profile email", "Space-separated scopes")
	rootCmd.PersistentFlags().Bool("pkce", true, "Use PKCE (Proof Key for Code Exchange)")
	rootCmd.PersistentFlags().Int("port", 0, "Port for local callback server (0 = auto-find available port)")
	rootCmd.PersistentFlags().Bool("verbose", true, "Enable verbose debug output")
	rootCmd.PersistentFlags().Bool("save-tokens", false, "Save tokens to file")
	rootCmd.PersistentFlags().String("token-file", "tokens.json", "File to save tokens")
	rootCmd.PersistentFlags().Bool("skip-tls-verify", false, "Skip TLS certificate verification (insecure)")
	rootCmd.PersistentFlags().String("config", "", "Config file (yaml, json, toml)")
	rootCmd.PersistentFlags().String("custom-auth-url", "", "Custom authorization URL (overrides discovery)")
	rootCmd.PersistentFlags().String("custom-token-url", "", "Custom token URL (overrides discovery)")

	// Configure viper to convert kebab-case to snake_case for mapstructure
	viper.SetEnvPrefix("OIDC")
	viper.SetEnvKeyReplacer(strings.NewReplacer("-", "_"))
	viper.AutomaticEnv()

	viper.BindPFlags(rootCmd.PersistentFlags())
}

func initConfig() {
	if configFile := viper.GetString("config"); configFile != "" {
		viper.SetConfigFile(configFile)
		if err := viper.ReadInConfig(); err != nil {
			log.Printf("Warning: Could not read config file: %v", err)
		}
	}

	// Manually map kebab-case flag keys to snake_case config keys
	// This is needed because viper stores flags with their original names (kebab-case)
	// but our struct uses snake_case in mapstructure tags
	flagMappings := map[string]string{
		"issuer-url":       "issuer_url",
		"client-id":        "client_id",
		"client-secret":    "client_secret",
		"redirect-url":     "redirect_url",
		"pkce":             "use_pkce",
		"save-tokens":      "save_tokens",
		"token-file":       "token_file",
		"skip-tls-verify":  "skip_tls_verify",
		"custom-auth-url":  "custom_auth_url",
		"custom-token-url": "custom_token_url",
	}

	for flagKey, configKey := range flagMappings {
		// Always set the value to ensure defaults are applied
		// viper.Get() will return the default value if not explicitly set
		val := viper.Get(flagKey)
		viper.Set(configKey, val)
	}

	// Ensure PKCE defaults to true if not explicitly set to false
	// This is important because Azure AD and many providers require PKCE
	if !viper.IsSet("pkce") {
		viper.Set("use_pkce", true)
	}

	// Unmarshal config
	if err := viper.Unmarshal(&cfg); err != nil {
		log.Fatalf("Error unmarshaling config: %v", err)
	}
}

// getRandomHighPort generates a random port in the dynamic/private port range (49152-65535)
func getRandomHighPort() (int, error) {
	// Use the dynamic/private port range (49152-65535) as defined by IANA
	minPort := 49152
	maxPort := 65535

	portRange := maxPort - minPort + 1
	randomBytes := make([]byte, 2)
	if _, err := rand.Read(randomBytes); err != nil {
		return 0, fmt.Errorf("failed to generate random port: %w", err)
	}

	// Convert 2 random bytes to a number in the port range
	randomNum := int(randomBytes[0])<<8 | int(randomBytes[1])
	port := minPort + (randomNum % portRange)

	return port, nil
}

func runClient(cmd *cobra.Command, args []string) error {
	debug("=== OIDC Client Debug Tool ===")
	debug("Version: %s (commit: %s, built: %s)", version, commit, date)
	debug("")

	// Validate required config
	if cfg.IssuerURL == "" {
		return fmt.Errorf("issuer-url is required")
	}
	if cfg.ClientID == "" {
		return fmt.Errorf("client-id is required")
	}

	// Use a random high port if not specified or set to 0
	actualPort := cfg.Port
	if actualPort == 0 {
		debug("=== Generating Random Port ===")
		var err error
		actualPort, err = getRandomHighPort()
		if err != nil {
			return fmt.Errorf("failed to generate random port: %w", err)
		}
		debug("Generated random port: %d", actualPort)
		cfg.Port = actualPort
		debug("")
	}

	// Update redirect URL if not explicitly set
	if cfg.RedirectURL == "" {
		cfg.RedirectURL = fmt.Sprintf("http://localhost:%d/callback", actualPort)
		debug("Auto-configured redirect URL: %s", cfg.RedirectURL)
	} else {
		// Parse and update the port in the redirect URL if it's localhost
		redirectURL, err := url.Parse(cfg.RedirectURL)
		if err == nil && (redirectURL.Hostname() == "localhost" || redirectURL.Hostname() == "127.0.0.1") {
			redirectURL.Host = fmt.Sprintf("%s:%d", redirectURL.Hostname(), actualPort)
			cfg.RedirectURL = redirectURL.String()
			debug("Updated redirect URL port to: %s", cfg.RedirectURL)
		}
	}

	debug("Configuration:")
	debug("  Issuer URL: %s", cfg.IssuerURL)
	debug("  Client ID: %s", cfg.ClientID)
	if cfg.ClientSecret != "" {
		debug("  Client Secret: %s (hidden)", maskSecret(cfg.ClientSecret))
	} else {
		debug("  Client Secret: (not set - public client)")
	}
	debug("  Redirect URL: %s", cfg.RedirectURL)
	debug("  Scopes: %s", cfg.Scopes)
	debug("  PKCE: %v", cfg.UsePKCE)
	debug("  Port: %d", cfg.Port)
	debug("  Verbose: %v", cfg.Verbose)
	debug("")

	ctx := context.Background()
	if cfg.SkipTLSVerify {
		debug("WARNING: TLS verification is disabled (insecure)")
		ctx = oidc.InsecureIssuerURLContext(ctx, cfg.IssuerURL)
	}

	// Step 1: Discover provider
	debug("=== Step 1: Discovering OIDC Provider ===")
	provider, err := oidc.NewProvider(ctx, cfg.IssuerURL)
	if err != nil {
		return fmt.Errorf("failed to discover provider: %w", err)
	}

	debug("Provider discovered successfully")
	debug("  Authorization Endpoint: %s", provider.Endpoint().AuthURL)
	debug("  Token Endpoint: %s", provider.Endpoint().TokenURL)

	// Fetch and display JWKS information
	debug("=== Fetching JWKS (JSON Web Key Set) ===")
	jwksURI, err := getJWKSURI(ctx, cfg.IssuerURL)
	if err != nil {
		debug("WARNING: Could not fetch JWKS URI: %v", err)
	} else {
		debug("  JWKS URI: %s", jwksURI)

		// Fetch JWKS
		jwks, err := fetchJWKS(ctx, jwksURI)
		if err != nil {
			debug("WARNING: Could not fetch JWKS: %v", err)
		} else {
			debug("  JWKS fetched successfully")
			debug("  Number of keys: %d", len(jwks.Keys))
			for i, key := range jwks.Keys {
				debug("  Key[%d]:", i)
				if key.KID != "" {
					debug("    Key ID (kid): %s", key.KID)
				}
				if key.KTY != "" {
					debug("    Key Type (kty): %s", key.KTY)
				}
				if key.Use != "" {
					debug("    Use (use): %s", key.Use)
				}
				if key.Algorithm != "" {
					debug("    Algorithm (alg): %s", key.Algorithm)
				}
			}
		}
	}
	debug("")

	// Override endpoints if custom URLs provided
	endpoint := provider.Endpoint()
	if cfg.CustomAuthURL != "" {
		debug("Using custom authorization URL: %s", cfg.CustomAuthURL)
		endpoint.AuthURL = cfg.CustomAuthURL
	}
	if cfg.CustomTokenURL != "" {
		debug("Using custom token URL: %s", cfg.CustomTokenURL)
		endpoint.TokenURL = cfg.CustomTokenURL
	}
	debug("")

	// Step 2: Setup OAuth2 config
	debug("=== Step 2: Setting up OAuth2 Configuration ===")

	// Create a custom HTTP client with browser-like headers for Azure AD SPA compatibility
	httpClient := &http.Client{
		Timeout: 30 * time.Second,
	}

	// Wrap the HTTP client to add browser-like headers
	originalTransport := httpClient.Transport
	if originalTransport == nil {
		originalTransport = http.DefaultTransport
	}
	httpClient.Transport = &headerTransport{
		base:    originalTransport,
		headers: make(http.Header),
	}

	// Add browser-like headers that Azure AD might expect
	redirectURLParsed, _ := url.Parse(cfg.RedirectURL)
	if redirectURLParsed != nil {
		httpClient.Transport.(*headerTransport).headers.Set("Origin", redirectURLParsed.Scheme+"://"+redirectURLParsed.Host)
		httpClient.Transport.(*headerTransport).headers.Set("Referer", cfg.RedirectURL)
	}
	httpClient.Transport.(*headerTransport).headers.Set("User-Agent", "Mozilla/5.0 (compatible; OIDC-Client/1.0)")

	// Create context with custom HTTP client
	ctx = context.WithValue(ctx, oauth2.HTTPClient, httpClient)

	oauth2Config := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  cfg.RedirectURL,
		Scopes:       strings.Fields(cfg.Scopes),
		Endpoint:     endpoint,
	}

	debug("OAuth2 Config:")
	debug("  Client ID: %s", oauth2Config.ClientID)
	debug("  Redirect URL: %s", oauth2Config.RedirectURL)
	debug("  Scopes: %v", oauth2Config.Scopes)
	debug("")

	// Step 3: Generate PKCE verifier if enabled
	var codeVerifier string
	var codeChallenge string
	if cfg.UsePKCE {
		debug("=== Step 3: Generating PKCE Parameters ===")
		codeVerifier, codeChallenge, err = generatePKCE()
		if err != nil {
			return fmt.Errorf("failed to generate PKCE: %w", err)
		}
		debug("PKCE Generated:")
		debug("  Code Verifier: %s", codeVerifier)
		debug("  Code Challenge: %s", codeChallenge)
		debug("  Code Challenge Method: S256")
		debug("")
	}

	// Step 4: Generate authorization URL
	debug("=== Step 4: Generating Authorization URL ===")
	authURL := oauth2Config.AuthCodeURL("state", oauth2.AccessTypeOffline)
	if cfg.UsePKCE {
		// Add PKCE parameters - URL encode the code challenge
		// Parse the URL to properly add query parameters
		parsedURL, err := url.Parse(authURL)
		if err != nil {
			return fmt.Errorf("failed to parse auth URL: %w", err)
		}
		q := parsedURL.Query()
		q.Set("code_challenge", codeChallenge)
		q.Set("code_challenge_method", "S256")
		parsedURL.RawQuery = q.Encode()
		authURL = parsedURL.String()
		debug("Authorization URL (with PKCE):")
	} else {
		debug("Authorization URL:")
	}
	debug("  %s", authURL)
	debug("")
	debug("Please open this URL in your browser to authorize...")
	fmt.Printf("\n🔗 Authorization URL:\n%s\n\n", authURL)

	// Step 5: Start callback server
	debug("=== Step 5: Starting Callback Server ===")
	debug("Listening on port %d for callback...", cfg.Port)

	var authCode string
	var state string
	var server *http.Server
	var receivedTokens *TokenInfo
	tokensReceived := make(chan *TokenInfo, 1) // Channel to receive tokens from browser
	callbackReceived := make(chan bool, 1)     // Channel to signal callback completion
	callbackError := make(chan error, 1)       // Channel for callback errors

	// Create a mux to handle callback route explicitly
	mux := http.NewServeMux()

	// Handle the callback path explicitly
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {

		debug("=== Step 6: Received Callback ===")
		debug("Callback received:")
		debug("  Method: %s", r.Method)
		debug("  Path: %s", r.URL.Path)
		debug("  URL: %s", r.URL.String())
		debug("  Query Params: %v", r.URL.Query())

		authCode = r.URL.Query().Get("code")
		state = r.URL.Query().Get("state")
		errorParam := r.URL.Query().Get("error")
		errorDescription := r.URL.Query().Get("error_description")

		if errorParam != "" {
			debug("ERROR from authorization server:")
			debug("  Error: %s", errorParam)
			debug("  Description: %s", errorDescription)
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `
<!DOCTYPE html>
<html>
<head>
	<title>Authorization Failed</title>
	<style>
		body { font-family: Arial, sans-serif; text-align: center; padding: 50px; }
		.error { color: red; font-size: 24px; }
		.details { margin-top: 20px; color: #666; }
	</style>
</head>
<body>
	<div class="error">✗ Authorization Failed</div>
	<div class="details">
		<p><strong>Error:</strong> %s</p>
		<p><strong>Description:</strong> %s</p>
	</div>
</body>
</html>
`, errorParam, errorDescription)
			// Signal error and shutdown
			callbackError <- fmt.Errorf("authorization failed: %s - %s", errorParam, errorDescription)
			go func() {
				time.Sleep(100 * time.Millisecond)
				shutdownServer(server)
			}()
			return
		}

		if authCode == "" {
			debug("ERROR: No authorization code received")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, "No authorization code received")
			callbackError <- fmt.Errorf("no authorization code received")
			return
		}

		debug("Authorization code received:")
		debug("  Code: %s", authCode)
		debug("  State: %s", state)
		debug("")

		// Store the code for the browser to use
		authCode = r.URL.Query().Get("code")
		state = r.URL.Query().Get("state")

		// Signal that callback was received
		callbackReceived <- true

		// Serve HTML page that will exchange the code for tokens in the browser
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)

		// Generate the token exchange page with JavaScript
		tokenEndpoint := endpoint.TokenURL
		clientID := cfg.ClientID
		redirectURI := cfg.RedirectURL
		codeVerifierJS := ""
		if cfg.UsePKCE && codeVerifier != "" {
			// Escape the code verifier for JavaScript string literal
			codeVerifierEscaped := strings.ReplaceAll(codeVerifier, `\`, `\\`)
			codeVerifierEscaped = strings.ReplaceAll(codeVerifierEscaped, `'`, `\'`)
			codeVerifierEscaped = strings.ReplaceAll(codeVerifierEscaped, "\n", `\n`)
			codeVerifierEscaped = strings.ReplaceAll(codeVerifierEscaped, "\r", `\r`)
			codeVerifierJS = fmt.Sprintf("			formData.append('code_verifier', '%s');\n", codeVerifierEscaped)
		}

		fmt.Fprintf(w, `
<!DOCTYPE html>
<html>
<head>
	<title>Exchanging Token...</title>
	<style>
		body { font-family: Arial, sans-serif; padding: 50px; max-width: 800px; margin: 0 auto; }
		.status { font-size: 18px; margin: 20px 0; }
		.success { color: green; }
		.error { color: red; }
		.loading { color: #666; }
		pre { background: #f5f5f5; padding: 15px; border-radius: 5px; overflow-x: auto; }
		.token-section { margin: 20px 0; }
		.token-label { font-weight: bold; margin-bottom: 5px; }
	</style>
</head>
<body>
	<h1>OIDC Token Exchange</h1>
	<div id="status" class="status loading">Exchanging authorization code for tokens...</div>
	<div id="results" style="display: none;"></div>

	<script>
		const code = new URLSearchParams(window.location.search).get('code');
		const tokenEndpoint = %q;
		const clientId = %q;
		const redirectUri = %q;
		
		if (!code) {
			document.getElementById('status').innerHTML = '<span class="error">No authorization code found</span>';
		} else {
			// Exchange code for tokens
			const formData = new URLSearchParams();
			formData.append('grant_type', 'authorization_code');
			formData.append('code', code);
			formData.append('client_id', clientId);
			formData.append('redirect_uri', redirectUri);
%s
			
			fetch(tokenEndpoint, {
				method: 'POST',
				headers: {
					'Content-Type': 'application/x-www-form-urlencoded',
				},
				body: formData.toString()
			})
			.then(response => response.json())
			.then(data => {
				if (data.error) {
					document.getElementById('status').innerHTML = 
						'<span class="error">Token exchange failed: ' + data.error + ' - ' + (data.error_description || '') + '</span>';
				} else {
					document.getElementById('status').innerHTML = '<span class="success">✓ Token exchange successful!</span>';
					
					// Display tokens
					const resultsDiv = document.getElementById('results');
					resultsDiv.style.display = 'block';
					
					let html = '<div class="token-section">';
					html += '<div class="token-label">Access Token:</div>';
					html += '<pre>' + JSON.stringify(data, null, 2) + '</pre>';
					html += '</div>';
					
					resultsDiv.innerHTML = html;
					
					// Send tokens back to server
					fetch('/tokens', {
						method: 'POST',
						headers: {
							'Content-Type': 'application/json',
						},
						body: JSON.stringify(data)
					})
					.then(() => {
						setTimeout(() => {
							document.getElementById('status').innerHTML += '<br><br>Tokens received by server. You can close this window.';
						}, 500);
					})
					.catch(err => {
						console.error('Failed to send tokens to server:', err);
					});
				}
			})
			.catch(error => {
				document.getElementById('status').innerHTML = 
					'<span class="error">Token exchange failed: ' + error.message + '</span>';
			});
		}
	</script>
</body>
</html>
`, tokenEndpoint, clientID, redirectURI, codeVerifierJS)
	})

	// Endpoint to receive tokens from browser
	mux.HandleFunc("/tokens", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var tokenData map[string]interface{}
		if err := json.NewDecoder(r.Body).Decode(&tokenData); err != nil {
			http.Error(w, "Failed to decode tokens", http.StatusBadRequest)
			return
		}

		debug("=== Tokens Received from Browser ===")
		debug("Token data: %+v", tokenData)

		// Convert to TokenInfo
		tokenInfo := &TokenInfo{
			Raw: tokenData,
		}

		if accessToken, ok := tokenData["access_token"].(string); ok {
			tokenInfo.AccessToken = accessToken
		}
		if refreshToken, ok := tokenData["refresh_token"].(string); ok {
			tokenInfo.RefreshToken = refreshToken
		}
		if idToken, ok := tokenData["id_token"].(string); ok {
			tokenInfo.IDToken = idToken
		}
		if tokenType, ok := tokenData["token_type"].(string); ok {
			tokenInfo.TokenType = tokenType
		}
		if expiresIn, ok := tokenData["expires_in"].(float64); ok {
			tokenInfo.ExpiresIn = int64(expiresIn)
		}

		// Send tokens to main goroutine
		tokensReceived <- tokenInfo

		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "OK")
	})

	// Handle root path as well (some providers might redirect there)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		debug("Received request for root path: %s", r.URL.String())
		if r.URL.Query().Get("code") != "" || r.URL.Query().Get("error") != "" {
			// Redirect to callback handler
			r.URL.Path = "/callback"
			mux.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	})

	// Catch-all handler for debugging
	mux.HandleFunc("/debug", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "Server is running on port %d\n", cfg.Port)
		fmt.Fprintf(w, "Redirect URL: %s\n", cfg.RedirectURL)
	})

	server = &http.Server{
		Addr:    fmt.Sprintf(":%d", cfg.Port),
		Handler: mux,
	}

	debug("Server configured:")
	debug("  Address: %s", server.Addr)
	debug("  Expected callback path: /callback")
	debug("  Redirect URL configured: %s", cfg.RedirectURL)

	// Handle graceful shutdown
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-sigChan
		debug("\nShutting down...")
		shutdownServer(server)
	}()

	// Start server in a goroutine so we can detect if it fails to start
	serverErr := make(chan error, 1)
	go func() {
		debug("Starting HTTP server on %s...", server.Addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			serverErr <- err
		}
	}()

	// Give server a moment to start
	time.Sleep(100 * time.Millisecond)
	select {
	case err := <-serverErr:
		return fmt.Errorf("callback server failed to start: %w", err)
	default:
		debug("Server started successfully, waiting for callback...")
	}

	// Wait for either callback completion or interrupt signal
	select {
	case <-callbackReceived:
		debug("Callback received, waiting for browser to exchange tokens...")
		debug("The browser will exchange the authorization code for tokens.")
		debug("Please wait for the token exchange to complete in your browser...")
	case err := <-callbackError:
		return err
	case <-sigChan:
		debug("\nShutdown signal received")
		shutdownServer(server)
		return fmt.Errorf("interrupted by user")
	case err := <-serverErr:
		return fmt.Errorf("server error: %w", err)
	}

	// Wait for tokens from browser
	debug("=== Step 7: Waiting for Token Exchange from Browser ===")
	select {
	case receivedTokens = <-tokensReceived:
		debug("Tokens received from browser!")
	case err := <-callbackError:
		return err
	case <-sigChan:
		debug("\nShutdown signal received")
		shutdownServer(server)
		return fmt.Errorf("interrupted by user")
	case <-time.After(5 * time.Minute):
		return fmt.Errorf("timeout waiting for token exchange from browser")
	}

	// Step 8: Parse and display tokens
	debug("=== Step 8: Parsing Tokens ===")
	tokenInfo := receivedTokens

	// Parse ID token if present
	if tokenInfo.IDToken != "" {
		debug("Parsing ID token...")

		// Try to decode without verification first (for debugging)
		var tokenHeader map[string]interface{}
		if header, payload, err := decodeJWT(tokenInfo.IDToken); err == nil {
			tokenHeader = header
			debug("ID token decoded (without verification):")
			debug("  Header: %+v", header)
			debug("  Payload keys: %v", getKeys(payload))

			// Extract key ID from header if present
			if kid, ok := header["kid"].(string); ok {
				debug("  Token Key ID (kid): %s", kid)
			}
			if alg, ok := header["alg"].(string); ok {
				debug("  Token Algorithm (alg): %s", alg)
			}
		}

		// Validate against JWKS
		debug("=== Validating ID Token Signature Against JWKS ===")
		jwksURI, err := getJWKSURI(ctx, cfg.IssuerURL)
		if err == nil {
			jwks, err := fetchJWKS(ctx, jwksURI)
			if err == nil {
				// Find the key used by this token
				if tokenHeader != nil {
					if kid, ok := tokenHeader["kid"].(string); ok {
						debug("  Looking for key with kid: %s", kid)
						found := false
						for _, key := range jwks.Keys {
							if key.KID == kid {
								found = true
								debug("  ✓ Found matching key:")
								debug("    Key ID: %s", key.KID)
								debug("    Key Type: %s", key.KTY)
								debug("    Algorithm: %s", key.Algorithm)
								break
							}
						}
						if !found {
							debug("  ⚠ WARNING: No matching key found in JWKS for kid: %s", kid)
						}
					}
				}
			}
		}

		// Try to verify with OIDC library (this uses JWKS internally)
		debug("=== Verifying ID Token with OIDC Library ===")
		verifier := provider.Verifier(&oidc.Config{
			ClientID: cfg.ClientID,
		})

		idToken, err := verifier.Verify(ctx, tokenInfo.IDToken)
		if err != nil {
			debug("✗ ID token verification FAILED: %v", err)
			debug("This might be expected if the token is from a different issuer or expired")
			debug("Token will still be displayed in decoded format")
		} else {
			debug("✓ ID token verified successfully using JWKS")
			debug("  Issuer: %s", idToken.Issuer)
			debug("  Subject: %s", idToken.Subject)
			debug("  Audience: %v", idToken.Audience)
			debug("  Expiry: %s", idToken.Expiry.Format(time.RFC3339))
			debug("  Issued At: %s", idToken.IssuedAt.Format(time.RFC3339))

			// Verify issuer matches
			if idToken.Issuer != cfg.IssuerURL {
				debug("  ⚠ WARNING: Token issuer (%s) does not match configured issuer (%s)", idToken.Issuer, cfg.IssuerURL)
			} else {
				debug("  ✓ Issuer matches configured issuer")
			}

			// Verify audience
			audienceMatch := false
			for _, aud := range idToken.Audience {
				if aud == cfg.ClientID {
					audienceMatch = true
					break
				}
			}
			if audienceMatch {
				debug("  ✓ Audience includes client ID")
			} else {
				debug("  ⚠ WARNING: Token audience (%v) does not include client ID (%s)", idToken.Audience, cfg.ClientID)
			}

			// Extract claims
			var claims map[string]interface{}
			if err := idToken.Claims(&claims); err == nil {
				tokenInfo.IDTokenClaims = claims
			}
		}
		debug("")
	}

	// Decode access token if it's a JWT
	if isJWT(tokenInfo.AccessToken) {
		debug("Access token appears to be a JWT, decoding...")
		if header, payload, err := decodeJWT(tokenInfo.AccessToken); err == nil {
			debug("Access token decoded:")
			debug("  Header: %+v", header)
			debug("  Payload keys: %v", getKeys(payload))
		}
	}

	displayTokenInfo(tokenInfo)

	// Step 9: Save tokens if requested
	if cfg.SaveTokens {
		debug("=== Step 9: Saving Tokens ===")
		if err := saveTokens(tokenInfo); err != nil {
			return fmt.Errorf("failed to save tokens: %w", err)
		}
		debug("Tokens saved to: %s", cfg.TokenFile)
	}

	debug("")
	debug("=== Complete ===")

	return nil
}

func generatePKCE() (verifier, challenge string, err error) {
	// Generate 32 random bytes (256 bits) for verifier
	verifierBytes := make([]byte, 32)
	if _, err := rand.Read(verifierBytes); err != nil {
		return "", "", err
	}

	// Base64URL encode (without padding)
	verifier = base64.RawURLEncoding.EncodeToString(verifierBytes)

	// Generate challenge: SHA256 hash of verifier, then base64URL encode
	hash := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(hash[:])

	return verifier, challenge, nil
}

func parseTokens(ctx context.Context, provider *oidc.Provider, token *oauth2.Token) (*TokenInfo, error) {
	info := &TokenInfo{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		TokenType:    token.TokenType,
		ExpiresIn:    int64(time.Until(token.Expiry).Seconds()),
		Raw:          make(map[string]interface{}),
	}

	// Extract raw token data
	if extra := token.Extra("id_token"); extra != nil {
		if idTokenStr, ok := extra.(string); ok {
			info.IDToken = idTokenStr
		}
	}

	// Add all extra fields to raw
	// token.Extra returns individual fields, so we need to check common fields
	commonFields := []string{"id_token", "scope", "expires_in", "token_type", "refresh_token"}
	for _, field := range commonFields {
		if val := token.Extra(field); val != nil {
			info.Raw[field] = val
		}
	}
	// Also store the access token in raw
	info.Raw["access_token"] = token.AccessToken

	// Parse ID token if present
	if info.IDToken != "" {
		debug("Parsing ID token...")
		verifier := provider.Verifier(&oidc.Config{
			ClientID: cfg.ClientID,
		})

		idToken, err := verifier.Verify(ctx, info.IDToken)
		if err != nil {
			debug("WARNING: Failed to verify ID token: %v", err)
			debug("This might be expected if the token is from a different issuer")
		} else {
			debug("ID token verified successfully")
			debug("  Issuer: %s", idToken.Issuer)
			debug("  Subject: %s", idToken.Subject)
			debug("  Audience: %v", idToken.Audience)
			debug("  Expiry: %s", idToken.Expiry.Format(time.RFC3339))
			debug("  Issued At: %s", idToken.IssuedAt.Format(time.RFC3339))
		}

		// Extract claims
		var claims map[string]interface{}
		if err := idToken.Claims(&claims); err == nil {
			info.IDTokenClaims = claims
		}
	}

	return info, nil
}

// decodeJWT decodes a JWT token without verification (just extracts header and payload)
func decodeJWT(tokenString string) (header map[string]interface{}, payload map[string]interface{}, err error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, nil, fmt.Errorf("invalid JWT format: expected 3 parts, got %d", len(parts))
	}

	// Decode header
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode header: %w", err)
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, nil, fmt.Errorf("failed to parse header JSON: %w", err)
	}

	// Decode payload
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to decode payload: %w", err)
	}
	if err := json.Unmarshal(payloadBytes, &payload); err != nil {
		return nil, nil, fmt.Errorf("failed to parse payload JSON: %w", err)
	}

	return header, payload, nil
}

// isJWT checks if a string looks like a JWT token
func isJWT(tokenString string) bool {
	parts := strings.Split(tokenString, ".")
	return len(parts) == 3
}

func displayTokenInfo(info *TokenInfo) {
	fmt.Println("\n" + strings.Repeat("=", 80))
	fmt.Println("TOKEN INFORMATION")
	fmt.Println(strings.Repeat("=", 80))

	fmt.Printf("\n📋 Access Token:\n")
	fmt.Printf("  Type: %s\n", info.TokenType)
	fmt.Printf("  Encoded Token: %s\n", truncate(info.AccessToken, 80))
	fmt.Printf("  Full Encoded Token: %s\n", info.AccessToken)
	fmt.Printf("  Expires In: %d seconds\n", info.ExpiresIn)

	// Decode access token if it's a JWT
	if isJWT(info.AccessToken) {
		debug("Decoding access token (JWT)...")
		header, payload, err := decodeJWT(info.AccessToken)
		if err != nil {
			debug("  Failed to decode access token: %v", err)
		} else {
			fmt.Printf("\n  Decoded Access Token:\n")
			fmt.Printf("    Header:\n")
			displayClaims(header, "      ")
			fmt.Printf("    Payload:\n")
			displayClaims(payload, "      ")
		}
	}

	if info.RefreshToken != "" {
		fmt.Printf("\n🔄 Refresh Token:\n")
		fmt.Printf("  Encoded Token: %s\n", truncate(info.RefreshToken, 80))
		fmt.Printf("  Full Encoded Token: %s\n", info.RefreshToken)

		// Decode refresh token if it's a JWT
		if isJWT(info.RefreshToken) {
			debug("Decoding refresh token (JWT)...")
			header, payload, err := decodeJWT(info.RefreshToken)
			if err != nil {
				debug("  Failed to decode refresh token: %v", err)
			} else {
				fmt.Printf("\n  Decoded Refresh Token:\n")
				fmt.Printf("    Header:\n")
				displayClaims(header, "      ")
				fmt.Printf("    Payload:\n")
				displayClaims(payload, "      ")
			}
		}
	}

	if info.IDToken != "" {
		fmt.Printf("\n🆔 ID Token:\n")
		fmt.Printf("  Encoded Token: %s\n", truncate(info.IDToken, 80))
		fmt.Printf("  Full Encoded Token: %s\n", info.IDToken)

		// Always decode ID token (it's always a JWT)
		debug("Decoding ID token...")
		header, payload, err := decodeJWT(info.IDToken)
		if err != nil {
			debug("  Failed to decode ID token: %v", err)
		} else {
			fmt.Printf("\n  Decoded ID Token:\n")
			fmt.Printf("    Header:\n")
			displayClaims(header, "      ")
			fmt.Printf("    Payload:\n")
			displayClaims(payload, "      ")
		}

		// Also show verified claims if available
		if len(info.IDTokenClaims) > 0 {
			fmt.Printf("\n  Verified Claims (from OIDC library):\n")
			displayClaims(info.IDTokenClaims, "    ")
		}
	}

	if len(info.Raw) > 0 {
		fmt.Printf("\n📦 Raw Token Response:\n")
		displayClaims(info.Raw, "  ")
	}

	fmt.Println("\n" + strings.Repeat("=", 80))
}

func displayClaims(claims map[string]interface{}, indent string) {
	for k, v := range claims {
		switch val := v.(type) {
		case map[string]interface{}:
			fmt.Printf("%s%s:\n", indent, k)
			displayClaims(val, indent+"  ")
		case []interface{}:
			fmt.Printf("%s%s: [\n", indent, k)
			for i, item := range val {
				if m, ok := item.(map[string]interface{}); ok {
					fmt.Printf("%s  [%d]:\n", indent, i)
					displayClaims(m, indent+"    ")
				} else {
					fmt.Printf("%s  [%d]: %v\n", indent, i, item)
				}
			}
			fmt.Printf("%s]\n", indent)
		default:
			fmt.Printf("%s%s: %v\n", indent, k, v)
		}
	}
}

func saveTokens(info *TokenInfo) error {
	jsonData, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(cfg.TokenFile, jsonData, 0600)
}

func shutdownServer(server *http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	server.Shutdown(ctx)
}

func debug(format string, args ...interface{}) {
	if cfg.Verbose {
		log.Printf("[DEBUG] "+format, args...)
	}
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func maskSecret(secret string) string {
	if len(secret) <= 8 {
		return "****"
	}
	return secret[:4] + "****" + secret[len(secret)-4:]
}

func getKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	return keys
}

// JWKS represents a JSON Web Key Set
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWK represents a JSON Web Key
type JWK struct {
	KID       string   `json:"kid"`
	KTY       string   `json:"kty"`
	Use       string   `json:"use"`
	Algorithm string   `json:"alg"`
	N         string   `json:"n"`        // RSA modulus
	E         string   `json:"e"`        // RSA exponent
	X5C       []string `json:"x5c"`      // X.509 certificate chain
	X5T       string   `json:"x5t"`      // X.509 certificate SHA-1 thumbprint
	X5TS256   string   `json:"x5t#S256"` // X.509 certificate SHA-256 thumbprint
}

// getJWKSURI fetches the well-known configuration and extracts the JWKS URI
func getJWKSURI(ctx context.Context, issuerURL string) (string, error) {
	wellKnownURL := strings.TrimSuffix(issuerURL, "/") + "/.well-known/openid-configuration"

	req, err := http.NewRequestWithContext(ctx, "GET", wellKnownURL, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}

	client := http.DefaultClient
	if ctx.Value(oauth2.HTTPClient) != nil {
		client = ctx.Value(oauth2.HTTPClient).(*http.Client)
	}

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to fetch well-known config: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	var config map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&config); err != nil {
		return "", fmt.Errorf("failed to decode well-known config: %w", err)
	}

	jwksURI, ok := config["jwks_uri"].(string)
	if !ok {
		return "", fmt.Errorf("jwks_uri not found in well-known configuration")
	}

	return jwksURI, nil
}

// fetchJWKS fetches the JWKS from the given URI
func fetchJWKS(ctx context.Context, jwksURI string) (*JWKS, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", jwksURI, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	client := http.DefaultClient
	if ctx.Value(oauth2.HTTPClient) != nil {
		client = ctx.Value(oauth2.HTTPClient).(*http.Client)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch JWKS: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	var jwks JWKS
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, fmt.Errorf("failed to decode JWKS: %w", err)
	}

	return &jwks, nil
}
