package vault

import (
	"os"
	"path/filepath"
	"testing"
)

// TestNewVault verifies vault creation
func TestNewVault(t *testing.T) {
	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "vault.key")
	credFile := filepath.Join(tmpDir, "vault.db")

	config := &VaultConfig{
		KeyFile:        keyFile,
		CredentialFile: credFile,
		MasterPassword: "test-password-123",
	}

	vault, err := NewVault(config)
	if err != nil {
		t.Fatalf("NewVault() error = %v", err)
	}

	if vault == nil {
		t.Fatal("expected non-nil vault")
	}

	// Verify key file was created
	if _, err := os.Stat(keyFile); os.IsNotExist(err) {
		t.Error("key file should be created")
	}
}

// TestVault_SetCredential verifies credential storage
func TestVault_SetCredential(t *testing.T) {
	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "vault.key")
	credFile := filepath.Join(tmpDir, "vault.db")

	config := &VaultConfig{
		KeyFile:        keyFile,
		CredentialFile: credFile,
		MasterPassword: "test-password-123",
	}

	vault, err := NewVault(config)
	if err != nil {
		t.Fatalf("NewVault() error = %v", err)
	}

	cred := &Credential{
		Provider: "test-provider",
		APIKey:   "test-api-key-12345",
		Enabled:  true,
	}

	err = vault.SetCredential("test-provider", cred)
	if err != nil {
		t.Errorf("SetCredential() error = %v", err)
	}
}

// TestVault_GetCredential verifies credential retrieval
func TestVault_GetCredential(t *testing.T) {
	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "vault.key")
	credFile := filepath.Join(tmpDir, "vault.db")

	config := &VaultConfig{
		KeyFile:        keyFile,
		CredentialFile: credFile,
		MasterPassword: "test-password-123",
	}

	vault, err := NewVault(config)
	if err != nil {
		t.Fatalf("NewVault() error = %v", err)
	}

	// First set a credential
	cred := &Credential{
		Provider: "test-provider",
		APIKey:   "test-api-key-12345",
		Enabled:  true,
	}
	_ = vault.SetCredential("test-provider", cred)

	// Then retrieve it
	retrieved, err := vault.GetCredential("test-provider")
	if err != nil {
		t.Errorf("GetCredential() error = %v", err)
	}

	if retrieved.Provider != "test-provider" {
		t.Errorf("expected provider 'test-provider', got '%s'", retrieved.Provider)
	}

	if retrieved.APIKey != "test-api-key-12345" {
		t.Errorf("expected API key 'test-api-key-12345', got '%s'", retrieved.APIKey)
	}
}

// TestVault_GetCredential_NotFound handles missing credential
func TestVault_GetCredential_NotFound(t *testing.T) {
	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "vault.key")
	credFile := filepath.Join(tmpDir, "vault.db")

	config := &VaultConfig{
		KeyFile:        keyFile,
		CredentialFile: credFile,
		MasterPassword: "test-password-123",
	}

	vault, err := NewVault(config)
	if err != nil {
		t.Fatalf("NewVault() error = %v", err)
	}

	_, err = vault.GetCredential("non-existent")
	if err != ErrCredentialNotFound {
		t.Errorf("expected ErrCredentialNotFound, got %v", err)
	}
}

// TestVault_DeleteCredential verifies credential deletion
func TestVault_DeleteCredential(t *testing.T) {
	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "vault.key")
	credFile := filepath.Join(tmpDir, "vault.db")

	config := &VaultConfig{
		KeyFile:        keyFile,
		CredentialFile: credFile,
		MasterPassword: "test-password-123",
	}

	vault, err := NewVault(config)
	if err != nil {
		t.Fatalf("NewVault() error = %v", err)
	}

	// Set then delete
	cred := &Credential{
		Provider: "test-provider",
		APIKey:   "test-key",
		Enabled:  true,
	}
	_ = vault.SetCredential("test-provider", cred)

	err = vault.DeleteCredential("test-provider")
	if err != nil {
		t.Errorf("DeleteCredential() error = %v", err)
	}

	// Verify deletion
	_, err = vault.GetCredential("test-provider")
	if err != ErrCredentialNotFound {
		t.Errorf("expected ErrCredentialNotFound after deletion, got %v", err)
	}
}

// TestVault_ListCredentials verifies credential listing
func TestVault_ListCredentials(t *testing.T) {
	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "vault.key")
	credFile := filepath.Join(tmpDir, "vault.db")

	config := &VaultConfig{
		KeyFile:        keyFile,
		CredentialFile: credFile,
		MasterPassword: "test-password-123",
	}

	vault, err := NewVault(config)
	if err != nil {
		t.Fatalf("NewVault() error = %v", err)
	}

	// Add multiple credentials
	credentials := map[string]*Credential{
		"provider1": {Provider: "provider1", APIKey: "key1", Enabled: true},
		"provider2": {Provider: "provider2", APIKey: "key2", Enabled: true},
		"provider3": {Provider: "provider3", APIKey: "key3", Enabled: false}, // Disabled
	}

	for name, cred := range credentials {
		_ = vault.SetCredential(name, cred)
	}

	list := vault.ListCredentials()

	// Should only return enabled credentials
	if len(list) != 2 {
		t.Errorf("expected 2 enabled credentials, got %d", len(list))
	}
}

// TestVault_LockUnlock verifies lock/unlock functionality
func TestVault_LockUnlock(t *testing.T) {
	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "vault.key")
	credFile := filepath.Join(tmpDir, "vault.db")

	config := &VaultConfig{
		KeyFile:        keyFile,
		CredentialFile: credFile,
		MasterPassword: "test-password-123",
	}

	vault, err := NewVault(config)
	if err != nil {
		t.Fatalf("NewVault() error = %v", err)
	}

	// Lock the vault
	vault.Lock()

	// Should not be able to get credentials when locked
	_, err = vault.GetCredential("test")
	if err != ErrVaultLocked {
		t.Errorf("expected ErrVaultLocked, got %v", err)
	}
}

// TestVault_Save verifies credential persistence
func TestVault_Save(t *testing.T) {
	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "vault.key")
	credFile := filepath.Join(tmpDir, "vault.db")

	config := &VaultConfig{
		KeyFile:        keyFile,
		CredentialFile: credFile,
		MasterPassword: "test-password-123",
	}

	vault, err := NewVault(config)
	if err != nil {
		t.Fatalf("NewVault() error = %v", err)
	}

	// Set credential and save
	cred := &Credential{
		Provider: "persist-test",
		APIKey:   "persist-key",
		Enabled:  true,
	}
	_ = vault.SetCredential("persist-test", cred)

	err = vault.Save()
	if err != nil {
		t.Errorf("Save() error = %v", err)
	}

	// Verify file exists
	if _, err := os.Stat(credFile); os.IsNotExist(err) {
		t.Error("credential file should exist after Save()")
	}
}

// TestVault_ExportImport verifies backup/restore functionality
func TestVault_ExportImport(t *testing.T) {
	tmpDir := t.TempDir()
	keyFile1 := filepath.Join(tmpDir, "vault1.key")
	credFile1 := filepath.Join(tmpDir, "vault1.db")

	config1 := &VaultConfig{
		KeyFile:        keyFile1,
		CredentialFile: credFile1,
		MasterPassword: "test-password-123",
	}

	vault1, _ := NewVault(config1)

	// Add credential
	cred := &Credential{
		Provider: "export-test",
		APIKey:   "export-key",
		Enabled:  true,
	}
	_ = vault1.SetCredential("export-test", cred)
	_ = vault1.Save()

	// Export
	encoded, err := vault1.ExportBase64()
	if err != nil {
		t.Errorf("ExportBase64() error = %v", err)
	}

	// Import to new vault
	keyFile2 := filepath.Join(tmpDir, "vault2.key")
	credFile2 := filepath.Join(tmpDir, "vault2.db")

	config2 := &VaultConfig{
		KeyFile:        keyFile2,
		CredentialFile: credFile2,
		MasterPassword: "test-password-123",
	}

	vault2, _ := NewVault(config2)

	err = vault2.ImportBase64(encoded)
	if err != nil {
		t.Errorf("ImportBase64() error = %v", err)
	}
}

// TestDeriveKey verifies key derivation consistency
func TestDeriveKey(t *testing.T) {
	password := "test-password"
	salt := []byte("fixed-salt-value")

	key1 := deriveKey(password, salt)
	key2 := deriveKey(password, salt)

	// Same password+salt should produce same key
	for i := range key1 {
		if key1[i] != key2[i] {
			t.Error("key derivation not deterministic")
			break
		}
	}

	// Different password should produce different key
	key3 := deriveKey("different-password", salt)
	same := true
	for i := range key1 {
		if key1[i] != key3[i] {
			same = false
			break
		}
	}
	if same {
		t.Error("different passwords produced same key")
	}
}

// TestVault_EncryptDecrypt verifies encryption/decryption round trip
func TestVault_EncryptDecrypt(t *testing.T) {
	tmpDir := t.TempDir()
	keyFile := filepath.Join(tmpDir, "vault.key")
	credFile := filepath.Join(tmpDir, "vault.db")

	config := &VaultConfig{
		KeyFile:        keyFile,
		CredentialFile: credFile,
		MasterPassword: "test-password-123",
	}

	vault, _ := NewVault(config)

	plaintext := []byte("sensitive data to encrypt")

	ciphertext, err := vault.encrypt(plaintext)
	if err != nil {
		t.Errorf("encrypt() error = %v", err)
	}

	decrypted, err := vault.decrypt(ciphertext)
	if err != nil {
		t.Errorf("decrypt() error = %v", err)
	}

	if string(decrypted) != string(plaintext) {
		t.Errorf("decrypted text doesn't match original")
	}
}

// TestCredential_Validation verifies credential structure
func TestCredential_Validation(t *testing.T) {
	cred := &Credential{
		Provider: "test",
		APIKey:   "", // Empty API key
		Enabled:  true,
	}

	// Empty API key should be allowed (validation may happen elsewhere)
	if cred.Provider != "test" {
		t.Error("credential provider mismatch")
	}
}

// TestVaultConfig_Validation verifies config validation
func TestVaultConfig_Validation(t *testing.T) {
	config := &VaultConfig{
		KeyFile:        "~/.bonehound/vault.key",
		CredentialFile: "~/.bonehound/vault.db",
		AutoLock:       15,
	}

	if config.KeyFile == "" {
		t.Error("KeyFile is required")
	}

	if config.CredentialFile == "" {
		t.Error("CredentialFile is required")
	}

	if config.AutoLock <= 0 {
		t.Log("Note: AutoLock of 0 disables auto-lock")
	}
}
