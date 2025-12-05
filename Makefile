.PHONY: build clean test install help

# Build the oidc-client binary
build:
	@echo "Building oidc-client..."
	@go build -o oidc-client .

# Clean build artifacts
clean:
	@echo "Cleaning..."
	@rm -f oidc-client
	@rm -f tokens.json

# Run tests
test:
	@echo "Running tests..."
	@go test -v ./...

# Install to GOPATH/bin
install:
	@echo "Installing..."
	@go install .

# Show help
help:
	@echo "Available targets:"
	@echo "  build    - Build the oidc-client binary"
	@echo "  clean    - Remove build artifacts"
	@echo "  test     - Run tests"
	@echo "  install  - Install to GOPATH/bin"
	@echo "  help     - Show this help message"

