//go:build linux

package credentialstore

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialEncodingRoundTrip(t *testing.T) {
	encoded, err := encodeCredentials([]byte("person@example.test"), []byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(encoded)
	credentials, err := decodeCredentials(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if credentials.Username != "person@example.test" || credentials.Password != "correct horse battery staple" {
		t.Fatalf("unexpected decoded credentials: %#v", credentials)
	}
}

func TestCredentialEncodingRejectsInvalidInputs(t *testing.T) {
	tests := []struct {
		name     string
		username []byte
		password []byte
	}{
		{name: "empty username", password: []byte("secret")},
		{name: "empty password", username: []byte("person")},
		{name: "invalid UTF-8", username: []byte{0xff}, password: []byte("secret")},
		{name: "too large", username: []byte("person"), password: bytes.Repeat([]byte("x"), maxSecretBytes)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := encodeCredentials(test.username, test.password); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestDecodeCredentialsRejectsMalformedBundle(t *testing.T) {
	malformed := [][]byte{
		nil,
		{0, 0, 0, 0, 'x', 'y'},
		{0, 0, 0, 9, 'x', 'y'},
		{0, 0, 0, 1, 0xff, 'y'},
	}
	for _, value := range malformed {
		if _, err := decodeCredentials(value); err == nil {
			t.Fatalf("expected an error for %v", value)
		}
	}
}

func TestParseSystemdVersion(t *testing.T) {
	version, err := parseSystemdVersion("systemd 257 (257.5-2)\n+PAM +AUDIT")
	if err != nil {
		t.Fatal(err)
	}
	if version != 257 {
		t.Fatalf("got %d, want 257", version)
	}
	for _, invalid := range []string{"", "systemd nope", "other 257", "systemd 0"} {
		if _, err := parseSystemdVersion(invalid); err == nil {
			t.Fatalf("expected an error for %q", invalid)
		}
	}
}

func TestReadPlatformUsesSystemdServiceCredential(t *testing.T) {
	directory := t.TempDir()
	encoded, err := encodeCredentials([]byte("service-user"), []byte("service-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(encoded)
	path := filepath.Join(directory, credentialName)
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", directory)
	credentials, err := readPlatform()
	if err != nil {
		t.Fatal(err)
	}
	if credentials.Username != "service-user" || credentials.Password != "service-password" {
		t.Fatalf("unexpected credentials: %#v", credentials)
	}
}

func TestReadPlatformRejectsRelativeServiceCredentialDirectory(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "relative")
	if _, err := readPlatform(); err == nil {
		t.Fatal("expected an error")
	}
}
