package monitor

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/arumes31/servworx/internal/config"
)

var (
	stopChan = make(chan struct{})
	wg       sync.WaitGroup

	defaultHttpClient = &http.Client{
		Timeout: 5 * time.Second,
	}
	insecureHttpClient = &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			// #nosec G402
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	// In-memory health check history (not persisted to disk)
	healthHistory = make(map[string][]string)
	historyMutex  sync.RWMutex

	// color codes
	colorGreen  = "\033[92m"
	colorBlue   = "\033[94m"
	colorYellow = "\033[93m"
	colorRed    = "\033[91m"
	colorReset  = "\033[0m"
)

// PushHistory adds a status entry to the in-memory history for a service.
func PushHistory(serviceName, status string) {
	historyMutex.Lock()
	defer historyMutex.Unlock()
	healthHistory[serviceName] = append(healthHistory[serviceName], status)
	if len(healthHistory[serviceName]) > 30 {
		healthHistory[serviceName] = healthHistory[serviceName][1:]
	}
}

// GetHistory returns a copy of the in-memory history for a service.
func GetHistory(serviceName string) []string {
	historyMutex.RLock()
	defer historyMutex.RUnlock()
	h := healthHistory[serviceName]
	if h == nil {
		return []string{}
	}
	result := make([]string, len(h))
	copy(result, h)
	return result
}

func LogAction(username, action, logType string) {
	timestamp := time.Now().Format("2006-01-02 15:04:05")
	color := colorReset
	switch logType {
	case "user":
		color = colorGreen
	case "system":
		color = colorBlue
	case "status":
		if strings.Contains(action, "Down") {
			color = colorRed
		} else {
			color = colorYellow
		}
	case "error":
		color = colorRed
	}
	fmt.Printf("%s[%s] %s: %s%s\n", color, timestamp, SanitizeLogField(username), SanitizeLogField(action), colorReset)
}

// SanitizeLogField escapes control characters (newlines, carriage returns,
// terminal escape sequences, Unicode line separators, ...) so that untrusted
// values such as submitted usernames or remote error messages cannot split a
// log record or forge additional ones.
func SanitizeLogField(s string) string {
	if !strings.ContainsFunc(s, needsLogEscape) {
		return s
	}

	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		if !needsLogEscape(r) {
			b.WriteRune(r)
			continue
		}
		switch r {
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r <= 0xFF {
				_, _ = fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				_, _ = fmt.Fprintf(&b, `\u%04x`, r)
			}
		}
	}
	return b.String()
}

func needsLogEscape(r rune) bool {
	return unicode.IsControl(r) || r == 0x2028 || r == 0x2029 || r == utf8.RuneError // 0x2028/0x2029: Unicode line/paragraph separators
}

// logServiceLine prints a monitoring message for a service as a single line.
func logServiceLine(serviceName, format string, args ...any) {
	fmt.Printf("%s: %s\n", SanitizeLogField(serviceName), SanitizeLogField(fmt.Sprintf(format, args...)))
}

func checkWebsite(url string, acceptedCodes []int, insecureSkip bool) (bool, string) {
	httpClient := defaultHttpClient
	if insecureSkip {
		httpClient = insecureHttpClient
	}
	resp, err := httpClient.Head(url)
	if err != nil {
		return false, fmt.Sprintf("Website is unreachable: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	// Check if the HEAD response code is already accepted before falling back to GET
	for _, code := range acceptedCodes {
		if resp.StatusCode == code {
			return true, fmt.Sprintf("Website returned status %d (accepted)", resp.StatusCode)
		}
	}

	// Only fall back to GET if HEAD returned 405/501 and the code wasn't explicitly accepted
	if resp.StatusCode == 405 || resp.StatusCode == 501 {
		resp2, err2 := httpClient.Get(url)
		if err2 != nil {
			return false, fmt.Sprintf("Website is unreachable: %v", err2)
		}
		defer func() { _ = resp2.Body.Close() }()
		resp = resp2
	}

	for _, code := range acceptedCodes {
		if resp.StatusCode == code {
			return true, fmt.Sprintf("Website returned status %d (accepted)", resp.StatusCode)
		}
	}
	return false, fmt.Sprintf("Website returned status %d (not accepted)", resp.StatusCode)
}

func restartContainers(containerNames, serviceName string) int64 {
	LogAction("System", fmt.Sprintf("Restarting Docker containers for %s", serviceName), "error")

	// Trigger self-healing restart notification if enabled
	if cfg, err := config.LoadConfig(); err == nil {
		for _, svc := range cfg.Services {
			if svc.Name == serviceName {
				if svc.AlertOnRestart {
					SendNotification(svc, "Down", fmt.Sprintf("Auto-restart initiated for containers: %s", containerNames))
				}
				break
			}
		}
	}
	_, _ = dockerRestart(containerNames, "System")

	lastRestart := time.Now().Unix()
	_ = config.UpdateStatus(func(s *config.Status) {
		for i := range s.Services {
			if s.Services[i].Name == serviceName {
				nowStr := time.Now().Format("2006-01-02 15:04:05")
				s.Services[i].LastFailure = &nowStr
				LogAction("System", fmt.Sprintf("Updated last_failure for %s to %s", serviceName, nowStr), "system")
			}
		}
	})
	return lastRestart
}

// dockerRestart runs "docker restart" for each valid container name in the
// comma-separated list. It returns how many containers were restarted and
// whether every restart succeeded.
func dockerRestart(containerNames, user string) (restarted int, ok bool) {
	ok = true
	for _, c := range strings.Split(containerNames, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !config.IsValidContainerName(c) {
			LogAction(user, fmt.Sprintf("Invalid container name blocked from restart: %s", c), "error")
			ok = false
			continue
		}
		fmt.Printf("Executing 'docker restart %s'\n", c)

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		// The "--" separator keeps the validated name from being parsed as a flag.
		// #nosec G204 -- validated, non-flag argument passed after "--"
		cmd := exec.CommandContext(ctx, "docker", "restart", "--", c)
		if err := cmd.Run(); err != nil {
			LogAction(user, fmt.Sprintf("Error restarting container %s: %v", c, err), "error")
			ok = false
		} else {
			restarted++
			fmt.Printf("Completed 'docker restart %s'\n", c)
		}
		cancel()
	}
	return restarted, ok
}

// ManualRestart restarts the containers of svc on behalf of user. It records
// the restart time like an automatic restart, so the grace period also
// protects a manually restarted service from an immediate automatic restart.
func ManualRestart(svc config.ServiceConfig, user string) {
	// Record the time once any container restarted, so a partly failed restart
	// still gets its grace period. An empty, valid list counts as a restart.
	restarted, ok := dockerRestart(svc.ContainerNames, user)
	if restarted == 0 && !ok {
		return
	}
	writeLastRestart(svc.Name, time.Now().Unix())
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	_ = config.UpdateStatus(func(s *config.Status) {
		for i := range s.Services {
			if s.Services[i].Name == svc.Name {
				s.Services[i].LastFailure = &nowStr
			}
		}
	})
	if !ok {
		LogAction(user, fmt.Sprintf("Forced restart for service %s: some containers failed to restart", svc.Name), "error")
		return
	}
	LogAction(user, fmt.Sprintf("Forced restart for service: %s", svc.Name), "user")
}

func getRestartFilename(name string) string {
	safeName := base64.URLEncoding.EncodeToString([]byte(name))
	return fmt.Sprintf("last_restart_%s.txt", safeName)
}

func readLastRestart(name string) int64 {
	path := filepath.Join(config.ConfigDir, getRestartFilename(name))
	// #nosec G304
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	val, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return 0
	}
	return val
}

func writeLastRestart(name string, val int64) {
	path := filepath.Join(config.ConfigDir, getRestartFilename(name))
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d", val)), 0600); err != nil {
		// Without the file the restart grace period is lost on the next start.
		LogAction("System", fmt.Sprintf("Failed to save restart time for %s: %v", name, err), "error")
	}
}

func updateServiceStatus(serviceName, status string) {
	_ = config.UpdateStatus(func(s *config.Status) {
		for i := range s.Services {
			if s.Services[i].Name == serviceName {
				if status == "Checking" {
					s.Services[i].Status = "Checking"
					LogAction("System", fmt.Sprintf("Service %s status: Checking", serviceName), "status")
					return
				}

				oldStatusStr := s.Services[i].LastStableStatus
				if oldStatusStr == "" {
					oldStatusStr = s.Services[i].Status
				}

				s.Services[i].Status = status

				if status != oldStatusStr {
					nowStr := time.Now().Format("2006-01-02 15:04:05")
					var transitionMsg string
					var shouldSend bool
					// Any change into Down counts, including Paused -> Down after a resume.
					if status == "Down" {
						s.Services[i].DownSince = &nowStr
						s.Services[i].UpSince = nil
						s.Services[i].LastFailure = &nowStr
						LogAction("System", fmt.Sprintf("Updated down_since for %s to %s", serviceName, nowStr), "system")
						transitionMsg = fmt.Sprintf("Service %s went Down! Integrity checks failed.", serviceName)

						// Retrieve config to check failure alerting rules
						if cfg, err := config.LoadConfig(); err == nil {
							for _, svc := range cfg.Services {
								if svc.Name == serviceName {
									shouldSend = svc.AlertOnFailure
									break
								}
							}
						}

						// Initialize/Reset tracking for down alerts
						nowUnix := time.Now().Unix()
						s.Services[i].LastAlertTime = &nowUnix
						s.Services[i].AlertCount = 1

					} else if status == "Up" {
						s.Services[i].UpSince = &nowStr
						s.Services[i].DownSince = nil
						LogAction("System", fmt.Sprintf("Updated up_since for %s to %s", serviceName, nowStr), "system")

						// Only a real recovery alerts; resuming a healthy paused service does not.
						if oldStatusStr == "Down" || oldStatusStr == "Unknown" {
							transitionMsg = fmt.Sprintf("Service %s recovered and is now Up.", serviceName)
						}

						// Retrieve config to check recovery alerting rules
						if cfg, err := config.LoadConfig(); transitionMsg != "" && err == nil {
							for _, svc := range cfg.Services {
								if svc.Name == serviceName {
									shouldSend = svc.AlertOnRecovery
									break
								}
							}
						}

						// Reset down alert tracking
						s.Services[i].LastAlertTime = nil
						s.Services[i].AlertCount = 0
					}

					if transitionMsg != "" && shouldSend {
						if cfg, err := config.LoadConfig(); err == nil {
							for _, svc := range cfg.Services {
								if svc.Name == serviceName {
									SendNotification(svc, status, transitionMsg)
									break
								}
							}
						}
					}
				} else if status == "Down" {
					// Service remains down, check for repeat alerts!
					if cfg, err := config.LoadConfig(); err == nil {
						for _, svc := range cfg.Services {
							if svc.Name == serviceName {
								if svc.AlertRepeatInterval > 0 {
									nowUnix := time.Now().Unix()
									lastAlert := int64(0)
									if s.Services[i].LastAlertTime != nil {
										lastAlert = *s.Services[i].LastAlertTime
									}

									// If LastAlertTime is not set yet, or repeat interval elapsed
									if lastAlert == 0 || (nowUnix-lastAlert) >= int64(svc.AlertRepeatInterval) {
										// Check max alerts cap
										if svc.AlertMaxRepeats == 0 || s.Services[i].AlertCount < svc.AlertMaxRepeats+1 {
											if svc.AlertOnFailure {
												canDispatch := true
												if svc.AlertSnoozeUntil > time.Now().Unix() || isQuietHours(time.Now(), svc.QuietHoursStart, svc.QuietHoursEnd) {
													canDispatch = false
												}
												if canDispatch {
													s.Services[i].LastAlertTime = &nowUnix
													s.Services[i].AlertCount++

													downStr := "unknown time"
													if s.Services[i].DownSince != nil {
														downStr = *s.Services[i].DownSince
													}

													repeatMsg := fmt.Sprintf("[Repeat Alert #%d] Service %s has been Down since %s.",
														s.Services[i].AlertCount-1, serviceName, downStr)

													SendNotification(svc, "Down", repeatMsg)
												}
											}
										}
									}
								}
								break
							}
						}
					}
				}
				s.Services[i].LastStableStatus = status
				LogAction("System", fmt.Sprintf("Service %s status: %s", serviceName, status), "status")
				break
			}
		}
	})

	if status != "Checking" {
		PushHistory(serviceName, status)
	}
}

func checkWithRetries(svc *config.ServiceConfig) (bool, bool) {
	success := false
	var message string
	for i := 1; i <= svc.Retries; i++ {
		success, message = checkWebsite(svc.WebsiteURL, svc.AcceptedStatusCodes, svc.InsecureSkipVerify)

		status := "Down"
		if success {
			status = "Up"
		}
		updateServiceStatus(svc.Name, status)

		logServiceLine(svc.Name, "%s", message)
		if success {
			return true, false
		} else if i < svc.Retries {
			logServiceLine(svc.Name, "Retry %d/%d failed, retrying in %d seconds...", i, svc.Retries, svc.Interval)

			select {
			case <-time.After(svc.IntervalDuration()):
				// waited
			case <-stopChan:
				return false, true
			}
		}
	}
	logServiceLine(svc.Name, "Max retries (%d) reached.", svc.Retries)
	return false, false
}

func handleServiceFailure(svc *config.ServiceConfig, restartAllowed bool, remainingGrace int64, lastRestart int64) int64 {
	if restartAllowed {
		newRestart := restartContainers(svc.ContainerNames, svc.Name)
		writeLastRestart(svc.Name, newRestart)
		return newRestart
	} else {
		logServiceLine(svc.Name, "Restart not allowed yet. Remaining grace period: %d seconds.", remainingGrace)
		LogAction("System", fmt.Sprintf("Service %s: Restart not allowed, remaining grace period: %d seconds", svc.Name, remainingGrace), "error")
		return lastRestart
	}
}

func getLatestServiceConfig(name string) *config.ServiceConfig {
	cfg, err := config.LoadConfig()
	if err != nil {
		return nil
	}
	for i := range cfg.Services {
		if cfg.Services[i].Name == name {
			return &cfg.Services[i]
		}
	}
	return nil
}

func calculateGracePeriod(gracePeriod int, lastRestart int64) (bool, int64) {
	now := time.Now().Unix()
	timeSinceLastRestart := now - lastRestart
	restartAllowed := timeSinceLastRestart >= int64(gracePeriod)
	remainingGrace := int64(gracePeriod) - timeSinceLastRestart
	if remainingGrace < 0 {
		remainingGrace = 0
	}
	return restartAllowed, remainingGrace
}

func runMonitoringCycle(currentSvc *config.ServiceConfig, lastRestart int64) (int64, bool) {
	updateServiceStatus(currentSvc.Name, "Checking")

	success, stopped := checkWithRetries(currentSvc)
	if stopped {
		return lastRestart, true
	}

	if !success {
		// Decide after the retries, and include manual restarts recorded on disk
		// meanwhile, so a container restarted by hand gets its grace period.
		lastRestart = max(lastRestart, readLastRestart(currentSvc.Name))
		restartAllowed, remainingGrace := calculateGracePeriod(currentSvc.GracePeriod, lastRestart)
		lastRestart = handleServiceFailure(currentSvc, restartAllowed, remainingGrace, lastRestart)
	}
	return lastRestart, false
}

func monitorService(svc config.ServiceConfig) {
	defer wg.Done()

	lastRestart := readLastRestart(svc.Name)

	ticker := time.NewTicker(svc.IntervalDuration())
	defer ticker.Stop()

	for {
		currentSvc := getLatestServiceConfig(svc.Name)
		if currentSvc == nil {
			return
		}

		if currentSvc.Paused {
			updateServiceStatus(currentSvc.Name, "Paused")
			select {
			case <-stopChan:
				return
			case <-ticker.C:
				continue
			}
		}

		var stopped bool
		lastRestart, stopped = runMonitoringCycle(currentSvc, lastRestart)
		if stopped {
			return
		}

		select {
		case <-stopChan:
			return
		case <-ticker.C:
			// wait for next interval
		}
	}
}

// lifecycleMu serialises StartMonitoring/StopMonitoring, so two requests that
// restart monitoring at once cannot close stopChan twice or race on it.
var lifecycleMu sync.Mutex

func StartMonitoring() {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	startMonitoringLocked()
}

func startMonitoringLocked() {
	cfg, err := config.LoadConfig()
	if err != nil {
		log.Printf("Failed to load config for monitoring: %v", err)
		return
	}

	// Rebuild status.json to match config.json order
	_ = config.UpdateStatus(func(s *config.Status) {
		var newStatus []config.ServiceStatus
		existing := make(map[string]config.ServiceStatus)
		for _, es := range s.Services {
			existing[es.Name] = es
		}

		for _, svc := range cfg.Services {
			if es, ok := existing[svc.Name]; ok {
				if es.LastStableStatus == "" {
					es.LastStableStatus = es.Status
					if es.LastStableStatus == "" {
						es.LastStableStatus = "Unknown"
					}
				}
				newStatus = append(newStatus, es)
			} else {
				newStatus = append(newStatus, config.ServiceStatus{
					Name:             svc.Name,
					Status:           "Unknown",
					LastStableStatus: "Unknown",
				})
				LogAction("System", fmt.Sprintf("Initialized status for new service: %s", svc.Name), "system")
			}
		}
		s.Services = newStatus
	})

	LogAction("System", "Monitoring threads started", "system")

	// Start threads
	for _, svc := range cfg.Services {
		wg.Add(1)
		go monitorService(svc)
	}
}

func StopMonitoring() {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	stopMonitoringLocked()
}

func stopMonitoringLocked() {
	close(stopChan) // broadcast stop to all goroutines
	wg.Wait()
	LogAction("System", "Monitoring threads stopped", "system")
	// Recreate channel for potential restart in UI actions
	stopChan = make(chan struct{})
}

func RestartMonitoring() {
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	stopMonitoringLocked()
	startMonitoringLocked()
}
