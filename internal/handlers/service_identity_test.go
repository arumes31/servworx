package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/arumes31/servworx/internal/config"
)

func updateForm(name, originalName string) string {
	v := url.Values{
		"form_action":           {"update"},
		"name":                  {name},
		"website_url":           {"http://example.com"},
		"container_names":       {"nginx"},
		"retries":               {"3"},
		"interval":              {"60"},
		"grace_period":          {"3600"},
		"accepted_status_codes": {"200"},
	}
	if originalName != "" {
		v.Set("original_name", originalName)
	}
	return v.Encode()
}

// Adding after a delete must not reuse an existing "ServiceN" name.
func TestHandleAddServicePOST_UniqueNameAfterDelete(t *testing.T) {
	cleanup := setupTestConfig(t)
	defer cleanup()
	initTestTemplates(t)

	_ = config.UpdateConfig(func(c *config.Config) {
		c.Services = []config.ServiceConfig{{Name: "Service2", WebsiteURL: "http://example.com"}}
	})
	HandleAddServicePOST(httptest.NewRecorder(), makeAuthenticatedRequest(t, "POST", "/add_service", "", "admin"))

	cfg, _ := config.LoadConfig()
	if len(cfg.Services) != 2 || cfg.Services[1].Name == "Service2" {
		t.Fatalf("expected a new unique name, got %+v", cfg.Services)
	}
}

func TestHandleUpdateServicePOST_RejectsDuplicateName(t *testing.T) {
	cleanup := setupTestConfig(t)
	defer cleanup()
	initTestTemplates(t)

	_ = config.UpdateConfig(func(c *config.Config) {
		c.Services = append(c.Services, config.ServiceConfig{Name: "other", WebsiteURL: "http://example.com"})
	})
	req := makeAuthenticatedRequest(t, "POST", "/update_service/0", updateForm("other", "test-service"), "admin")
	req.SetPathValue("index", "0")
	rr := httptest.NewRecorder()
	HandleUpdateServicePOST(rr, req)

	if !strings.Contains(rr.Body.String(), "already exists") {
		t.Errorf("expected duplicate-name error, got %d", rr.Code)
	}
	if cfg, _ := config.LoadConfig(); cfg.Services[0].Name != "test-service" {
		t.Errorf("service was renamed to a duplicate: %+v", cfg.Services)
	}
}

// A form rendered before the list changed must not edit another service.
func TestHandleUpdateServicePOST_StaleIndexRejected(t *testing.T) {
	cleanup := setupTestConfig(t)
	defer cleanup()
	initTestTemplates(t)

	req := makeAuthenticatedRequest(t, "POST", "/update_service/0", updateForm("renamed", "deleted-service"), "admin")
	req.SetPathValue("index", "0")
	rr := httptest.NewRecorder()
	HandleUpdateServicePOST(rr, req)

	if rr.Code == http.StatusSeeOther || !strings.Contains(rr.Body.String(), "reload") {
		t.Errorf("expected stale-form error, got %d", rr.Code)
	}
	if cfg, _ := config.LoadConfig(); cfg.Services[0].Name != "test-service" {
		t.Errorf("stale form changed the wrong service: %+v", cfg.Services)
	}
}

func TestHandleDeleteService_StaleIndexRejected(t *testing.T) {
	cleanup := setupTestConfig(t)
	defer cleanup()
	initTestTemplates(t)

	body := url.Values{"form_action": {"delete"}, "original_name": {"deleted-service"}}.Encode()
	req := makeAuthenticatedRequest(t, "POST", "/update_service/0", body, "admin")
	req.SetPathValue("index", "0")
	HandleUpdateServicePOST(httptest.NewRecorder(), req)

	if cfg, _ := config.LoadConfig(); len(cfg.Services) != 1 {
		t.Errorf("stale delete removed a different service: %+v", cfg.Services)
	}
}

func TestHandlePauseMonitoringPOST_StaleIndexRejected(t *testing.T) {
	cleanup := setupTestConfig(t)
	defer cleanup()
	initTestTemplates(t)

	body := url.Values{"original_name": {"deleted-service"}}.Encode()
	req := makeAuthenticatedRequest(t, "POST", "/pause_monitoring/0", body, "admin")
	req.SetPathValue("index", "0")
	rr := httptest.NewRecorder()
	HandlePauseMonitoringPOST(rr, req)

	if rr.Code != http.StatusConflict {
		t.Errorf("expected 409 for a stale pause request, got %d", rr.Code)
	}
	if cfg, _ := config.LoadConfig(); cfg.Services[0].Paused {
		t.Error("stale request paused a different service")
	}
}

func TestSplitIncompleteRune(t *testing.T) {
	euro := []byte("€") // 3 bytes
	complete, rest := splitIncompleteRune(append([]byte("ab"), euro[:2]...))
	if string(complete) != "ab" || string(append(rest, euro[2])) != "€" {
		t.Fatalf("got %q / %q", complete, rest)
	}
	complete, rest = splitIncompleteRune([]byte("ab€"))
	if string(complete) != "ab€" || rest != nil {
		t.Fatalf("complete text was split: %q / %q", complete, rest)
	}
}
