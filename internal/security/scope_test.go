
package security

import "testing"

func TestScopeAllowsAuthorizedHost(t *testing.T) {
	scope := Scope{
		AllowedHosts: []string{"example.com"},
	}

	err := scope.Allows("https://example.com")

	if err != nil {
		t.Fatalf("expected authorized host, got %v", err)
	}
}

func TestScopeBlocksUnknownHost(t *testing.T) {
	scope := Scope{
		AllowedHosts: []string{"example.com"},
	}

	err := scope.Allows("https://other-example.com")

	if err == nil {
		t.Fatal("expected unauthorized host to be blocked")
	}
}

func TestScopeBlocksPrivateIP(t *testing.T) {
	scope := Scope{
		AllowedHosts: []string{"127.0.0.1"},
	}

	err := scope.Allows("http://127.0.0.1")

	if err == nil {
		t.Fatal("expected private IP to be blocked")
	}
}

func TestScopeBlocksUnsupportedScheme(t *testing.T) {
	scope := Scope{
		AllowedHosts: []string{"example.com"},
	}

	err := scope.Allows("ftp://example.com")

	if err == nil {
		t.Fatal("expected unsupported scheme to be blocked")
	}
}
