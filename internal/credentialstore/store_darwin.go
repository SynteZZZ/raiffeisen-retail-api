//go:build darwin

package credentialstore

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const (
	account         = "raiffeisen-online"
	usernameService = "io.github.syntezzz.raiffeisen-sync.username"
	passwordService = "io.github.syntezzz.raiffeisen-sync.password"
)

func readPlatform() (Credentials, error) {
	username, err := readSecret(usernameService)
	if err != nil {
		return Credentials{}, fmt.Errorf("read username from Keychain: %w", err)
	}
	password, err := readSecret(passwordService)
	if err != nil {
		return Credentials{}, fmt.Errorf("read password from Keychain: %w", err)
	}
	if username == "" || password == "" {
		return Credentials{}, fmt.Errorf("Keychain credentials must not be empty")
	}
	return Credentials{Username: username, Password: password}, nil
}

func setupPlatformInteractive() error {
	fmt.Fprintln(os.Stderr, "Keychain setup stores both values locally. Input is hidden by macOS.")
	fmt.Fprintln(os.Stderr, "At the first password prompt, enter your Raiffeisen Online username.")
	if err := addSecret(usernameService); err != nil {
		return fmt.Errorf("store username in Keychain: %w", err)
	}
	fmt.Fprintln(os.Stderr, "At the second password prompt, enter your Raiffeisen Online password.")
	if err := addSecret(passwordService); err != nil {
		return fmt.Errorf("store password in Keychain: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Credentials stored in macOS Keychain.")
	return nil
}

func readSecret(service string) (string, error) {
	cmd := exec.Command("/usr/bin/security", "find-generic-password", "-a", account, "-s", service, "-w")
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("security command failed: %w (%s)", err, sanitizedSecurityError(stderr.String()))
	}
	return strings.TrimRight(stdout.String(), "\r\n"), nil
}

func addSecret(service string) error {
	cmd := exec.Command("/usr/bin/security", "add-generic-password", "-U", "-a", account, "-s", service, "-w")
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func sanitizedSecurityError(message string) string {
	message = strings.TrimSpace(message)
	if message == "" {
		return "no details"
	}
	if len(message) > 200 {
		return message[:200] + "…"
	}
	return message
}
