// Package vault implements encrypted API credential storage
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/crypto/argon2"
)

// Credential represents a single API credential entry
type Credential struct {
	Provider   string `json:"provider"`
	APIKey     string `json:"api_key"`
	APISecret  string `json:"api_secret,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"`
	Tier       string `json:"tier,omitempty"`
	Enabled    bool   `json:"enabled"`
	Metadata   map[string]interface{} `json:"metadata,omitempty"`
}

// VaultConfig holds vault initialization parameters
type VaultConfig struct {
	MasterPassword string `json:"-"` // Never marshal
	KeyFile        string `json:"key_file"`
	CredentialFile string `json:"credential_file"`
	AutoLock       int    `json:"auto_lock_minutes"`
}

// Vault manages encrypted credential storage
type Vault struct {
	mu           sync.RWMutex
	credentials  map[string]*Credential
	masterKey    []byte
	keyFile      string
	credentialFile string
	unlocked     bool
	autoLockChan chan struct{}
}

var (
	ErrVaultLocked     = errors.New("vault is locked")
	ErrInvalidPassword = errors.New("invalid master password")
	ErrCredentialNotFound = errors.New("credential not found")
)

// NewVault creates a new encrypted vault instance
func NewVault(config *VaultConfig) (*Vault, error) {
	v := &Vault{
		credentials:  make(map[string]*Credential),
		keyFile:      config.KeyFile,
		credentialFile: config.CredentialFile,
		autoLockChan: make(chan struct{}),
		unlocked:     true, // Vault is unlocked after successful creation with password
	}

	if err := v.loadOrCreateKey(); err != nil {
		return nil, err
	}

	if err := v.loadCredentials(config.MasterPassword); err != nil && !os.IsNotExist(err) {
		return nil, err
	}

	return v, nil
}

// loadOrCreateKey loads existing key or generates new one
func (v *Vault) loadOrCreateKey() error {
	if _, err := os.Stat(v.keyFile); os.IsNotExist(err) {
		return v.generateKey()
	}

	data, err := os.ReadFile(v.keyFile)
	if err != nil {
		return err
	}

	v.masterKey = data
	return nil
}

// generateKey creates a new encryption key
func (v *Vault) generateKey() error {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(v.keyFile), 0700); err != nil {
		return err
	}

	if err := os.WriteFile(v.keyFile, key, 0600); err != nil {
		return err
	}

	v.masterKey = key
	return nil
}

// deriveKey generates encryption key from password using Argon2
func deriveKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, 3, 64*1024, 4, 32)
}

// encrypt encrypts plaintext using AES-GCM
func (v *Vault) encrypt(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(v.masterKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

// decrypt decrypts ciphertext using AES-GCM
func (v *Vault) decrypt(ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(v.masterKey)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, errors.New("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// Lock secures the vault
func (v *Vault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.unlocked = false
	v.masterKey = nil
}

// Unlock opens the vault with password
func (v *Vault) Unlock(password string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if err := v.loadOrCreateKey(); err != nil {
		return err
	}

	if err := v.loadCredentials(password); err != nil {
		return err
	}

	v.unlocked = true
	return nil
}

// loadCredentials decrypts and loads credentials from disk
func (v *Vault) loadCredentials(password string) error {
	data, err := os.ReadFile(v.credentialFile)
	if err != nil {
		return err
	}

	// Decrypt the credentials file
	plaintext, err := v.decrypt(data)
	if err != nil {
		return ErrInvalidPassword
	}

	var creds map[string]*Credential
	if err := json.Unmarshal(plaintext, &creds); err != nil {
		return err
	}

	v.credentials = creds
	return nil
}

// Save persists encrypted credentials to disk
func (v *Vault) Save() error {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if !v.unlocked {
		return ErrVaultLocked
	}

	plaintext, err := json.MarshalIndent(v.credentials, "", "  ")
	if err != nil {
		return err
	}

	ciphertext, err := v.encrypt(plaintext)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(v.credentialFile), 0700); err != nil {
		return err
	}

	return os.WriteFile(v.credentialFile, ciphertext, 0600)
}

// GetCredential retrieves a provider credential
func (v *Vault) GetCredential(provider string) (*Credential, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	if !v.unlocked {
		return nil, ErrVaultLocked
	}

	cred, exists := v.credentials[provider]
	if !exists {
		return nil, ErrCredentialNotFound
	}

	if !cred.Enabled {
		return nil, errors.New("credential disabled")
	}

	return cred, nil
}

// SetCredential stores or updates a credential
func (v *Vault) SetCredential(provider string, cred *Credential) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.unlocked {
		return ErrVaultLocked
	}

	v.credentials[provider] = cred
	return nil
}

// ListCredentials returns all enabled provider names
func (v *Vault) ListCredentials() []string {
	v.mu.RLock()
	defer v.mu.RUnlock()

	names := make([]string, 0, len(v.credentials))
	for name, cred := range v.credentials {
		if cred.Enabled {
			names = append(names, name)
		}
	}
	return names
}

// DeleteCredential removes a credential
func (v *Vault) DeleteCredential(provider string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if !v.unlocked {
		return ErrVaultLocked
	}

	if _, exists := v.credentials[provider]; !exists {
		return ErrCredentialNotFound
	}

	delete(v.credentials, provider)
	return nil
}

// ExportBase64 exports encrypted vault as base64 string
func (v *Vault) ExportBase64() (string, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	data, err := os.ReadFile(v.credentialFile)
	if err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(data), nil
}

// ImportBase64 imports encrypted vault from base64 string
func (v *Vault) ImportBase64(encoded string) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}

	return os.WriteFile(v.credentialFile, data, 0600)
}
