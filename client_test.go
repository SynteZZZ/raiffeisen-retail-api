package raiffeisen

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestValidateBankURL(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr bool
	}{
		{name: "bank", value: "https://rol.raiffeisenbank.rs/Retail/Home/Login"},
		{name: "bank explicit TLS port", value: "https://rol.raiffeisenbank.rs:443/Retail"},
		{name: "http", value: "http://rol.raiffeisenbank.rs/Retail", wantErr: true},
		{name: "lookalike", value: "https://rol.raiffeisenbank.rs.attacker.example/Retail", wantErr: true},
		{name: "userinfo trick", value: "https://rol.raiffeisenbank.rs@attacker.example/Retail", wantErr: true},
		{name: "nonstandard port", value: "https://rol.raiffeisenbank.rs:8443/Retail", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			parsed, err := url.Parse(test.value)
			if err != nil {
				t.Fatal(err)
			}
			err = validateBankURL(parsed)
			if (err != nil) != test.wantErr {
				t.Fatalf("validateBankURL() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}

func TestHostLockedTransportBlocksBeforeNetwork(t *testing.T) {
	called := false
	transport := &hostLockedTransport{base: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		called = true
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})}
	request, err := http.NewRequest(http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.RoundTrip(request); err == nil {
		t.Fatal("RoundTrip() allowed an off-host request")
	}
	if called {
		t.Fatal("underlying transport was called for an off-host request")
	}
}
