//go:build !darwin && !linux

package credentialstore

import "fmt"

func readPlatform() (Credentials, error) {
	return Credentials{}, fmt.Errorf("credential storage is supported only on macOS and Linux")
}

func setupPlatformInteractive() error {
	return fmt.Errorf("credential storage is supported only on macOS and Linux")
}
