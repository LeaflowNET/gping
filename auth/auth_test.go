package auth

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LeaflowNET/gping"
	"github.com/zalando/go-keyring"
)

type fakeKeyring struct {
	data    map[string]string
	failSet error
}

func (f *fakeKeyring) Get(service, user string) (string, error) {
	v, ok := f.data[service+"/"+user]
	if !ok {
		return "", keyring.ErrNotFound
	}
	return v, nil
}
func (f *fakeKeyring) Set(service, user, pw string) error {
	if f.failSet != nil {
		return f.failSet
	}
	if f.data == nil {
		f.data = map[string]string{}
	}
	f.data[service+"/"+user] = pw
	return nil
}
func (f *fakeKeyring) Delete(service, user string) error {
	delete(f.data, service+"/"+user)
	return nil
}

func TestSharedLeaflowCredentialStoreInterop(t *testing.T) {
	dir := t.TempDir()
	kr := &fakeKeyring{}
	store := newCredentialStoreAt(dir, "default", StorageAuto, kr)

	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	in := &Credentials{
		AccountToken:   "acct-jwt-1",
		AccountExpires: exp,
		RefreshToken:   "ref-tok-1",
		Account:        "alice@leaflow.net",
		Offline:        true,
	}
	if err := store.Save(in); err != nil {
		t.Fatalf("Save keyring: %v", err)
	}
	raw, err := kr.Get("leaflow-cli", "default")
	if err != nil || !strings.Contains(raw, `"account_token":"acct-jwt-1"`) {
		t.Fatalf("unexpected keyring payload: %q err=%v", raw, err)
	}

	// Simulate keychain size limit failure -> falls back to 0600 file and deletes stale keyring entry.
	kr.failSet = errors.New("item too big")
	in.AccountToken = "acct-jwt-2"
	if err := store.Save(in); err != nil {
		t.Fatalf("Save fallback file: %v", err)
	}
	if _, err := kr.Get("leaflow-cli", "default"); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("expected stale keyring entry deleted on fallback, got err=%v", err)
	}
	info, err := os.Stat(filepath.Join(dir, "credentials", "default.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 fallback file, got info=%v err=%v", info, err)
	}
	loaded, err := store.Load()
	if err != nil || loaded.AccountToken != "acct-jwt-2" || !loaded.Offline {
		t.Fatalf("unexpected loaded creds: %+v err=%v", loaded, err)
	}

	// Simulate recovery back to keychain -> fallback file must be removed.
	kr.failSet = nil
	in.AccountToken = "acct-jwt-3"
	if err := store.Save(in); err != nil {
		t.Fatalf("Save back to keyring: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "credentials", "default.json")); !os.IsNotExist(err) {
		t.Fatalf("expected fallback file removed after keyring save, err=%v", err)
	}
	if err := store.Clear(); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrNoCredentials) || !errors.Is(err, gping.ErrNoCredentials) {
		t.Fatalf("expected shared ErrNoCredentials after Clear, got %v", err)
	}
}

func TestConfigRoundTripAndDomainRewrite(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LEAFLOW_CONFIG_DIR", dir)
	t.Setenv("LEAFLOW_CONFIG", "")
	t.Setenv("LEAFLOW_PROJECT", "")
	t.Setenv("LEAFLOW_DOMAIN", "")

	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	ec := cfg.EditContext("staging")
	ec.Domain = "leaflow.test"
	ec.Project = "proj-123"
	cfg.Current = "staging"
	if err := cfg.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	reloaded, err := LoadConfig("")
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	eff := reloaded.EffectiveContext("", "")
	if eff.Project != "proj-123" || eff.Issuer != DefaultIssuer || eff.ClientID != DefaultClientID {
		t.Fatalf("unexpected effective context: %+v", eff)
	}
	if got := eff.ResolveServiceURL("ping", DefaultProjectAPI); got != "https://ping.leaflow.test" {
		t.Fatalf("expected rewritten domain, got %q", got)
	}
}

func TestValidateContextNameAndURL(t *testing.T) {
	for _, bad := range []string{"", ".", "..", "../prod", "a/b", `a\b`, "a\x00b"} {
		if err := ValidateContextName(bad); err == nil {
			t.Fatalf("expected ValidateContextName(%q) to fail", bad)
		}
	}
	if err := ValidateSafeHTTPURL("http://evil.example/v1/dispatches", false); err == nil {
		t.Fatal("expected error for non-loopback plaintext http://")
	}
	if err := ValidateSafeHTTPURL("https://api.ping.je/v1/dispatches", false); err != nil {
		t.Fatalf("https:// should be permitted: %v", err)
	}
}
