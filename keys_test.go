package identity

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
)

func TestConcurrentFirstStartPreservesOneIdentity(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key")
	keys := make(chan ed25519.PrivateKey, 16)
	ready := make(chan struct{})
	for range cap(keys) {
		go func() {
			<-ready
			key, err := LoadOrGenerateKey(path)
			if err != nil {
				t.Error(err)
			}
			keys <- key
		}()
	}
	close(ready)
	first := <-keys
	for i := 1; i < cap(keys); i++ {
		if key := <-keys; !bytes.Equal(key, first) {
			t.Error("identity changed during simultaneous first start")
		}
	}
	if key, err := LoadOrGenerateKey(path); err != nil || !bytes.Equal(key, first) {
		t.Fatalf("persisted identity changed: %v", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Fatalf("unexpected files: %v %v", entries, err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("unexpected key permissions: %v %v", info, err)
	}
}
