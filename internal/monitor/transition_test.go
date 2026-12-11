package monitor

import (
	"testing"

	"github.com/arumes31/servworx/internal/config"
)

// Resuming a paused service that is down must count as going Down.
func TestUpdateServiceStatusPausedToDown(t *testing.T) {
	config.ClearCache()
	orig := config.ConfigDir
	config.SetConfigDir(t.TempDir())
	t.Cleanup(func() { config.SetConfigDir(orig); config.ClearCache() })

	_ = config.UpdateStatus(func(s *config.Status) {
		s.Services = []config.ServiceStatus{{Name: "svc", Status: "Paused", LastStableStatus: "Paused"}}
	})

	updateServiceStatus("svc", "Down")
	st, _ := config.LoadStatus()
	if st.Services[0].DownSince == nil || st.Services[0].AlertCount != 1 {
		t.Fatalf("Paused -> Down not treated as a transition: %+v", st.Services[0])
	}
}

func TestUpdateServiceStatusPausedToUpSetsUpSince(t *testing.T) {
	config.ClearCache()
	orig := config.ConfigDir
	config.SetConfigDir(t.TempDir())
	t.Cleanup(func() { config.SetConfigDir(orig); config.ClearCache() })

	_ = config.UpdateStatus(func(s *config.Status) {
		s.Services = []config.ServiceStatus{{Name: "svc", Status: "Paused", LastStableStatus: "Paused"}}
	})

	updateServiceStatus("svc", "Up")
	st, _ := config.LoadStatus()
	if st.Services[0].UpSince == nil {
		t.Fatalf("Paused -> Up did not set UpSince: %+v", st.Services[0])
	}
}

// A manual restart must start the grace period like an automatic one.
func TestManualRestartRecordsRestartTime(t *testing.T) {
	config.ClearCache()
	orig := config.ConfigDir
	config.SetConfigDir(t.TempDir())
	t.Cleanup(func() { config.SetConfigDir(orig); config.ClearCache() })

	ManualRestart(config.ServiceConfig{Name: "svc", ContainerNames: ""}, "admin")
	if readLastRestart("svc") == 0 {
		t.Fatal("manual restart did not record the restart time")
	}
}

// Two requests restarting monitoring at once must not close stopChan twice.
func TestRestartMonitoringConcurrent(t *testing.T) {
	config.ClearCache()
	orig := config.ConfigDir
	config.SetConfigDir(t.TempDir())
	t.Cleanup(func() { config.SetConfigDir(orig); config.ClearCache() })
	_ = config.SaveConfig(&config.Config{Users: map[string]string{}, Services: []config.ServiceConfig{}})

	StartMonitoring()
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() { RestartMonitoring(); done <- struct{}{} }()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	StopMonitoring()
}
