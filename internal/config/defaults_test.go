package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A hand-written service without retries or grace_period must not mean
// "restart every cycle without checking".
func TestServiceConfigMissingRetriesAndGraceGetDefaults(t *testing.T) {
	var s ServiceConfig
	if err := json.Unmarshal([]byte(`{"name":"x"}`), &s); err != nil {
		t.Fatal(err)
	}
	if s.Retries != DefaultRetries || s.GracePeriod != DefaultGracePeriodSeconds {
		t.Fatalf("got retries=%d grace=%d, want %d and %d", s.Retries, s.GracePeriod, DefaultRetries, DefaultGracePeriodSeconds)
	}
}

func TestWriteJSONIsAtomicAndLeavesNoTempFiles(t *testing.T) {
	ClearCache()
	dir := t.TempDir()
	orig := ConfigDir
	SetConfigDir(dir)
	t.Cleanup(func() { SetConfigDir(orig); ClearCache() })

	for i := 0; i < 3; i++ {
		if err := UpdateStatus(func(s *Status) { s.Services = []ServiceStatus{{Name: "a", Status: "Up"}} }); err != nil {
			t.Fatal(err)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("temporary file left behind: %s", e.Name())
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, StatusFile))
	if err != nil {
		t.Fatal(err)
	}
	var st Status
	if err := json.Unmarshal(data, &st); err != nil || len(st.Services) != 1 {
		t.Fatalf("status file not valid: %v %s", err, data)
	}
	if fi, _ := os.Stat(filepath.Join(dir, StatusFile)); fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("status file permissions too open: %v", fi.Mode().Perm())
	}
}
