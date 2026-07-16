package credentialstore

type Credentials struct {
	Username string
	Password string
}

func Read() (Credentials, error) {
	return readPlatform()
}

func SetupInteractive() error {
	return setupPlatformInteractive()
}
