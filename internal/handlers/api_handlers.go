package handlers

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/arumes31/servworx/internal/auth"
	"github.com/arumes31/servworx/internal/config"
	"github.com/arumes31/servworx/internal/monitor"
)

type APIServiceStatus struct {
	config.ServiceStatus
	History []string `json:"history"`
}

type APIStatusResponse struct {
	Services []APIServiceStatus `json:"services"`
}

type APIViewData struct {
	Services []config.ServiceConfig `json:"services"`
	Status   APIStatusResponse      `json:"status"`
}

func HandleAPIStatusGET(w http.ResponseWriter, r *http.Request) {
	cfg, errCfg := config.LoadConfig()
	status, errStatus := config.LoadStatus()

	if errCfg != nil || errStatus != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = fmt.Fprintf(w, `{"error": "Failed to load configuration"}`)
		return
	}

	currentTime := time.Now().Unix()

	apiStatus := APIStatusResponse{}
	for i := range cfg.Services {
		if i < len(status.Services) {
			history := enrichServiceStatus(cfg.Services[i], &status.Services[i], currentTime)
			apiStatus.Services = append(apiStatus.Services, APIServiceStatus{
				ServiceStatus: status.Services[i],
				History:       history,
			})
		}
	}

	w.Header().Set("Content-Type", "application/json")
	data := APIViewData{
		Services: cfg.Services,
		Status:   apiStatus,
	}

	jsonBytes, err := json.Marshal(data)
	if err == nil {
		_, _ = w.Write(jsonBytes)
	} else {
		http.Error(w, "Server error rendering JSON", http.StatusInternalServerError)
	}
}

func HandleAPILogsStreamGET(w http.ResponseWriter, r *http.Request) {
	username, _ := auth.GetSession(r)
	sessionCtx, ok := auth.SessionContext(r)
	if !ok {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	idx, ok := parseIndex(w, r)
	if !ok {
		return
	}

	cfg, err := config.LoadConfig()
	if err != nil {
		http.Error(w, "System error loading config", http.StatusInternalServerError)
		return
	}
	if idx < 0 || idx >= len(cfg.Services) {
		http.Error(w, "Invalid service index", http.StatusBadRequest)
		return
	}

	svc := cfg.Services[idx]
	containers := strings.Split(svc.ContainerNames, ",")

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	var targetContainer string
	for _, c := range containers {
		c = strings.TrimSpace(c)
		if c != "" {
			if config.IsValidContainerName(c) {
				targetContainer = c
				break
			} else {
				monitor.LogAction(username, fmt.Sprintf("Invalid container name blocked from log stream: %s", c), "error")
			}
		}
	}

	if targetContainer == "" {
		_, _ = fmt.Fprintf(w, "data: No valid containers found\n\n")
		flusher.Flush()
		return
	}

	// The stream outlives the server read timeout, and must end as soon as the
	// client disconnects or the session expires, is logged out or revoked.
	_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stopAfter := context.AfterFunc(sessionCtx, cancel)
	defer stopAfter()

	// #nosec G204 G702
	cmd := exec.CommandContext(ctx, "docker", "logs", "-f", "--tail", "50", "--", targetContainer)
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		_, _ = fmt.Fprintf(w, "data: Error getting logs pipe\n\n")
		flusher.Flush()
		return
	}

	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprintf(w, "data: Error starting logs command\n\n")
		flusher.Flush()
		return
	}

	// Read line by line, so normal lines are never split across two events.
	// ReadLine returns lines longer than the 64 KiB buffer in pieces, which
	// keeps memory bounded without stopping the stream.
	reader := bufio.NewReaderSize(stdoutPipe, 64*1024)
	var carry []byte // incomplete UTF-8 sequence held back from the previous piece
	for ctx.Err() == nil {
		chunk, isPrefix, err := reader.ReadLine()
		chunk = append(carry, chunk...)
		carry = nil
		if isPrefix {
			chunk, carry = splitIncompleteRune(chunk)
		}
		if line := strings.ReplaceAll(string(chunk), "\r", ""); line != "" {
			_, _ = fmt.Fprintf(w, "data: %s\n\n", line)
			flusher.Flush()
		}
		if err != nil {
			break
		}
	}
	cancel()
	_ = cmd.Wait()
}

func HandleAPINotificationTestPOST(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 10<<20) // 10MB limit
	_ = r.ParseForm()

	idxStr := r.FormValue("index")
	idx, err := strconv.Atoi(idxStr)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"success": false, "error": "Invalid service index"}`)
		return
	}

	provider := r.FormValue("provider")
	if provider == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"success": false, "error": "Provider not specified"}`)
		return
	}

	cfg, err := config.LoadConfig()
	if err != nil || idx < 0 || idx >= len(cfg.Services) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"success": false, "error": "Service not found"}`)
		return
	}

	svc := cfg.Services[idx]

	err = monitor.SendTestNotification(svc, provider)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "error": err.Error()})
	} else {
		_, _ = fmt.Fprintf(w, `{"success": true, "message": "Test alert dispatched successfully!"}`)
	}
}

// maxSnoozeMinutes caps an alert snooze at one year.
const maxSnoozeMinutes = 365 * 24 * 60

func HandleAPISnoozePOST(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 10<<20) // 10MB limit
	_ = r.ParseForm()

	username, _ := auth.GetSession(r)
	idx, ok := parseIndex(w, r)
	if !ok {
		return
	}

	durationStr := r.FormValue("duration")
	durationMins, err := strconv.Atoi(durationStr)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"success": false, "error": "Invalid duration"}`)
		return
	}

	if durationMins < 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"success": false, "error": "Invalid duration"}`)
		return
	}
	// Clamp before multiplying so huge inputs cannot overflow.
	durationMins = min(durationMins, maxSnoozeMinutes)

	var snoozeUntil int64
	if durationMins > 0 {
		snoozeUntil = time.Now().Unix() + int64(durationMins)*60
	} else {
		snoozeUntil = 0
	}

	var svcName string
	_ = config.UpdateConfig(func(c *config.Config) {
		if idx >= 0 && idx < len(c.Services) {
			c.Services[idx].AlertSnoozeUntil = snoozeUntil
			svcName = c.Services[idx].Name
		}
	})

	action := "Alerts snoozed"
	if snoozeUntil == 0 {
		action = "Alerts unsnoozed"
	}
	// No monitor restart: alerts read the saved config each time, and a restart
	// would reset the failure count of every service.
	monitor.LogAction(username, fmt.Sprintf("%s for service %s", action, svcName), "user")

	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"success": true, "message": %q}`, action)
}

// splitIncompleteRune splits off a UTF-8 sequence cut short at the end of b,
// so a long log line sent in pieces never splits a character across events.
func splitIncompleteRune(b []byte) (complete, rest []byte) {
	for i := 1; i <= utf8.UTFMax && i <= len(b); i++ {
		if utf8.RuneStart(b[len(b)-i]) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i], append([]byte(nil), b[len(b)-i:]...)
			}
			break
		}
	}
	return b, nil
}
