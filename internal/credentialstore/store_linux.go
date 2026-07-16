//go:build linux

package credentialstore

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const (
	systemdCredsPath  = "/usr/bin/systemd-creds"
	minimumSystemd    = 256
	credentialName    = "io.github.syntezzz.raiffeisen-sync.credentials"
	credentialFile    = "credentials.cred"
	maxSecretBytes    = 4096
	maxEncryptedBytes = 64 * 1024
	maxDiagnostic     = 4096
)

func readPlatform() (Credentials, error) {
	if runtimeDirectory := os.Getenv("CREDENTIALS_DIRECTORY"); runtimeDirectory != "" {
		if !filepath.IsAbs(runtimeDirectory) {
			return Credentials{}, fmt.Errorf("systemd credential directory must be absolute")
		}
		plaintext, err := readPrivateFile(filepath.Join(runtimeDirectory, credentialName), maxSecretBytes)
		if err != nil {
			return Credentials{}, fmt.Errorf("read systemd service credential: %w", err)
		}
		defer wipe(plaintext)
		credentials, err := decodeCredentials(plaintext)
		if err != nil {
			return Credentials{}, fmt.Errorf("decode systemd service credential: %w", err)
		}
		return credentials, nil
	}
	if err := validateSystemdCreds(); err != nil {
		return Credentials{}, err
	}
	directory, err := credentialDirectory()
	if err != nil {
		return Credentials{}, err
	}
	ciphertext, err := readPrivateFile(filepath.Join(directory, credentialFile), maxEncryptedBytes)
	if err != nil {
		return Credentials{}, fmt.Errorf("read encrypted credentials: %w", err)
	}
	plaintext, err := runSystemdCreds([]string{
		"--user", "--quiet", "--name=" + credentialName,
		"decrypt", "-", "-",
	}, ciphertext, maxSecretBytes)
	wipe(ciphertext)
	if err != nil {
		return Credentials{}, fmt.Errorf("decrypt credentials: %w", err)
	}
	defer wipe(plaintext)
	credentials, err := decodeCredentials(plaintext)
	if err != nil {
		return Credentials{}, fmt.Errorf("decode credentials: %w", err)
	}
	return credentials, nil
}

func setupPlatformInteractive() error {
	if err := validateSystemdCreds(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "Linux setup encrypts one user-scoped credential with systemd-creds.")
	fmt.Fprintln(os.Stderr, "Input is read only from /dev/tty with terminal echo disabled.")
	username, err := readTTYSecret("Raiffeisen Online username: ")
	if err != nil {
		return err
	}
	defer wipe(username)
	password, err := readTTYSecret("Raiffeisen Online password: ")
	if err != nil {
		return err
	}
	defer wipe(password)
	confirmation, err := readTTYSecret("Confirm password: ")
	if err != nil {
		return err
	}
	defer wipe(confirmation)
	if subtle.ConstantTimeCompare(password, confirmation) != 1 {
		return fmt.Errorf("password confirmation does not match")
	}
	plaintext, err := encodeCredentials(username, password)
	if err != nil {
		return err
	}
	defer wipe(plaintext)
	ciphertext, err := runSystemdCreds([]string{
		"--user", "--quiet", "--with-key=auto", "--name=" + credentialName,
		"encrypt", "-", "-",
	}, plaintext, maxEncryptedBytes)
	if err != nil {
		return fmt.Errorf("encrypt credentials: %w", err)
	}
	defer wipe(ciphertext)
	directory, err := credentialDirectory()
	if err != nil {
		return err
	}
	if err := ensurePrivateDirectory(directory); err != nil {
		return err
	}
	if err := writePrivateFile(directory, credentialFile, ciphertext); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Encrypted credentials stored in %s.\n", filepath.Join(directory, credentialFile))
	return nil
}

func validateSystemdCreds() error {
	var stat syscall.Stat_t
	if err := syscall.Lstat(systemdCredsPath, &stat); err != nil {
		return fmt.Errorf("systemd-creds is required at %s: %w", systemdCredsPath, err)
	}
	if stat.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return fmt.Errorf("refusing non-regular %s", systemdCredsPath)
	}
	if stat.Uid != 0 || stat.Mode&0o022 != 0 {
		return fmt.Errorf("refusing unsafe %s ownership or permissions", systemdCredsPath)
	}
	output, err := runSystemdCreds([]string{"--version"}, nil, maxDiagnostic)
	if err != nil {
		return fmt.Errorf("check systemd-creds version: %w", err)
	}
	version, err := parseSystemdVersion(string(output))
	if err != nil {
		return err
	}
	if version < minimumSystemd {
		return fmt.Errorf("systemd %d or newer is required for user-scoped credentials (found %d); refusing an insecure fallback", minimumSystemd, version)
	}
	return nil
}

func parseSystemdVersion(output string) (int, error) {
	fields := strings.Fields(output)
	if len(fields) < 2 || fields[0] != "systemd" {
		return 0, fmt.Errorf("unexpected systemd-creds version output")
	}
	version, err := strconv.Atoi(fields[1])
	if err != nil || version <= 0 {
		return 0, fmt.Errorf("unexpected systemd-creds version output")
	}
	return version, nil
}

func credentialDirectory() (string, error) {
	config, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config directory: %w", err)
	}
	if !filepath.IsAbs(config) {
		return "", fmt.Errorf("user config directory must be absolute")
	}
	return filepath.Join(config, "raiffeisen-sync", "credentials"), nil
}

func readTTYSecret(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open controlling terminal: %w", err)
	}
	defer tty.Close()
	if _, err := fmt.Fprint(tty, prompt); err != nil {
		return nil, fmt.Errorf("write terminal prompt: %w", err)
	}
	secret, readErr := term.ReadPassword(int(tty.Fd()))
	_, newlineErr := fmt.Fprintln(tty)
	if readErr != nil {
		return nil, fmt.Errorf("read hidden terminal input: %w", readErr)
	}
	if newlineErr != nil {
		wipe(secret)
		return nil, fmt.Errorf("finish terminal prompt: %w", newlineErr)
	}
	return secret, nil
}

func encodeCredentials(username, password []byte) ([]byte, error) {
	if len(username) == 0 || len(password) == 0 {
		return nil, fmt.Errorf("credentials must not be empty")
	}
	if len(username)+len(password)+4 > maxSecretBytes {
		return nil, fmt.Errorf("credentials exceed the supported size")
	}
	if !utf8.Valid(username) || !utf8.Valid(password) {
		return nil, fmt.Errorf("credentials must be valid UTF-8")
	}
	encoded := make([]byte, 4+len(username)+len(password))
	binary.BigEndian.PutUint32(encoded[:4], uint32(len(username)))
	copy(encoded[4:], username)
	copy(encoded[4+len(username):], password)
	return encoded, nil
}

func decodeCredentials(encoded []byte) (Credentials, error) {
	if len(encoded) < 6 || len(encoded) > maxSecretBytes {
		return Credentials{}, fmt.Errorf("invalid credential bundle size")
	}
	usernameLength := int(binary.BigEndian.Uint32(encoded[:4]))
	if usernameLength <= 0 || usernameLength >= len(encoded)-4 {
		return Credentials{}, fmt.Errorf("invalid credential bundle framing")
	}
	username := encoded[4 : 4+usernameLength]
	password := encoded[4+usernameLength:]
	if !utf8.Valid(username) || !utf8.Valid(password) {
		return Credentials{}, fmt.Errorf("credentials are not valid UTF-8")
	}
	return Credentials{Username: string(username), Password: string(password)}, nil
}

func runSystemdCreds(arguments []string, input []byte, outputLimit int) ([]byte, error) {
	cmd := exec.Command(systemdCredsPath, arguments...)
	cmd.Stdin = bytes.NewReader(input)
	stdout := &limitedBuffer{limit: outputLimit}
	stderr := &limitedBuffer{limit: maxDiagnostic}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("systemd-creds failed: %w (%s)", err, sanitizedDiagnostic(stderr.String()))
	}
	if stdout.exceeded {
		return nil, fmt.Errorf("systemd-creds output exceeded %d bytes", outputLimit)
	}
	return append([]byte(nil), stdout.Bytes()...), nil
}

type limitedBuffer struct {
	bytes.Buffer
	limit    int
	exceeded bool
}

func (buffer *limitedBuffer) Write(value []byte) (int, error) {
	originalLength := len(value)
	remaining := buffer.limit - buffer.Len()
	if remaining < len(value) {
		buffer.exceeded = true
		if remaining < 0 {
			remaining = 0
		}
		value = value[:remaining]
	}
	_, _ = buffer.Buffer.Write(value)
	return originalLength, nil
}

func (buffer *limitedBuffer) String() string {
	return buffer.Buffer.String()
}

func sanitizedDiagnostic(message string) string {
	message = strings.TrimSpace(message)
	if message == "" {
		return "no details"
	}
	return message
}

func ensurePrivateDirectory(directory string) error {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create credential directory: %w", err)
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return fmt.Errorf("inspect credential directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("credential directory must be a real directory")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Getuid() {
		return fmt.Errorf("credential directory must be owned by the current user")
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("protect credential directory: %w", err)
	}
	return nil
}

func writePrivateFile(directory, filename string, contents []byte) error {
	temporary, err := os.CreateTemp(directory, ".credentials-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary credential file: %w", err)
	}
	temporaryName := temporary.Name()
	committed := false
	defer func() {
		_ = temporary.Close()
		if !committed {
			_ = os.Remove(temporaryName)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("protect temporary credential file: %w", err)
	}
	if _, err := temporary.Write(contents); err != nil {
		return fmt.Errorf("write encrypted credentials: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync encrypted credentials: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close encrypted credentials: %w", err)
	}
	target := filepath.Join(directory, filename)
	if err := os.Rename(temporaryName, target); err != nil {
		return fmt.Errorf("commit encrypted credentials: %w", err)
	}
	committed = true
	if err := os.Chmod(target, 0o600); err != nil {
		return fmt.Errorf("protect encrypted credentials: %w", err)
	}
	dir, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open credential directory: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync credential directory: %w", err)
	}
	return nil
}

func readPrivateFile(path string, limit int) ([]byte, error) {
	descriptor, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(descriptor), path)
	if file == nil {
		_ = unix.Close(descriptor)
		return nil, fmt.Errorf("open credential file")
	}
	defer file.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(descriptor, &stat); err != nil {
		return nil, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || int(stat.Uid) != os.Getuid() || stat.Mode&0o077 != 0 {
		return nil, fmt.Errorf("credential file has unsafe type, ownership, or permissions")
	}
	contents, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil {
		return nil, err
	}
	if len(contents) == 0 || len(contents) > limit {
		wipe(contents)
		return nil, fmt.Errorf("credential file has invalid size")
	}
	return contents, nil
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
