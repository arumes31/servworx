package handlers

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/arumes31/servworx/internal/config"
	"github.com/arumes31/servworx/internal/monitor"
)

var templates *template.Template

func InitTemplates(templateDir string) {
	templates = template.Must(template.New("").Funcs(template.FuncMap{
		"div": func(a, b int) int {
			if b == 0 {
				return 0
			}
			return a / b
		},
	}).ParseGlob(filepath.Join(templateDir, "*.html")))
}

func hashPassword(password string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(bytes), err
}

func checkPassword(password, storedHash string) bool {
	if strings.HasPrefix(storedHash, "$2") {
		return bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(password)) == nil
	}
	if len(storedHash) == 64 {
		sum := sha256.Sum256([]byte(password))
		return subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(storedHash)) == 1
	}
	return false
}

// defaultPasswordCache remembers, per stored hash, whether it is the legacy
// default "changeme". requireAuth asks on every admin request (including the
// 5-second status poll), and a bcrypt comparison costs ~50-100 ms of CPU.
var defaultPasswordCache sync.Map

// isDefaultPassword reports whether storedHash is the hash of "changeme".
func isDefaultPassword(storedHash string) bool {
	if v, ok := defaultPasswordCache.Load(storedHash); ok {
		return v.(bool)
	}
	isDefault := checkPassword("changeme", storedHash)
	defaultPasswordCache.Store(storedHash, isDefault)
	return isDefault
}

// dummyPasswordHash is compared against when a login names an unknown user, so
// the response time does not reveal which usernames exist.
var dummyPasswordHash = sync.OnceValue(func() string {
	h, _ := bcrypt.GenerateFromPassword([]byte("servworx-dummy-password"), bcrypt.DefaultCost)
	return string(h)
})

// migratePasswordToBcrypt replaces the verified legacy hash with a bcrypt hash
// of the same password. The replacement only happens if the stored hash is
// still legacyHash, so a password change that committed in the meantime is
// never overwritten with the old password.
func migratePasswordToBcrypt(username, password, legacyHash string) {
	newHash, err := hashPassword(password)
	if err != nil {
		monitor.LogAction("System", fmt.Sprintf("Failed to migrate password for %s: %v", username, err), "error")
		return
	}
	migrated := false
	err = config.UpdateConfig(func(cfg *config.Config) {
		if cfg.Users[username] == legacyHash {
			cfg.Users[username] = newHash
			migrated = true
		}
	})
	switch {
	case err != nil:
		monitor.LogAction("System", fmt.Sprintf("Failed to migrate password for %s: %v", username, err), "error")
	case !migrated:
		monitor.LogAction("System", fmt.Sprintf("Skipped password hash migration for user %s: password changed concurrently", username), "system")
	default:
		monitor.LogAction("System", fmt.Sprintf("Migrated password hash to bcrypt for user: %s", username), "system")
	}
}

func formatDuration(seconds int64) string {
	if seconds <= 0 {
		return "0 seconds"
	}
	days := seconds / (24 * 3600)
	seconds %= (24 * 3600)
	hours := seconds / 3600
	seconds %= 3600
	minutes := seconds / 60
	seconds %= 60

	var parts []string
	if days > 0 {
		s := ""
		if days != 1 {
			s = "s"
		}
		parts = append(parts, fmt.Sprintf("%d day%s", days, s))
	}
	if hours > 0 {
		s := ""
		if hours != 1 {
			s = "s"
		}
		parts = append(parts, fmt.Sprintf("%d hour%s", hours, s))
	}
	if minutes > 0 {
		s := ""
		if minutes != 1 {
			s = "s"
		}
		parts = append(parts, fmt.Sprintf("%d minute%s", minutes, s))
	}
	if seconds > 0 || len(parts) == 0 {
		s := ""
		if seconds != 1 {
			s = "s"
		}
		parts = append(parts, fmt.Sprintf("%d second%s", seconds, s))
	}
	return strings.Join(parts, ", ")
}

func getNotificationProviders() map[string]bool {
	return map[string]bool{
		"webhook":  os.Getenv("NOTIFICATION_WEBHOOK_URL") != "",
		"teams":    os.Getenv("NOTIFICATION_MSTEAMS_URL") != "",
		"telegram": os.Getenv("NOTIFICATION_TELEGRAM_TOKEN") != "" && os.Getenv("NOTIFICATION_TELEGRAM_CHAT_ID") != "",
		"email":    os.Getenv("NOTIFICATION_SMTP_HOST") != "" && os.Getenv("NOTIFICATION_SMTP_PORT") != "" && os.Getenv("NOTIFICATION_SMTP_FROM") != "" && os.Getenv("NOTIFICATION_SMTP_TO") != "",
		"discord":  os.Getenv("NOTIFICATION_DISCORD_URL") != "",
		"gotify":   os.Getenv("NOTIFICATION_GOTIFY_URL") != "" && os.Getenv("NOTIFICATION_GOTIFY_TOKEN") != "",
		"pushover": os.Getenv("NOTIFICATION_PUSHOVER_TOKEN") != "" && os.Getenv("NOTIFICATION_PUSHOVER_USER") != "",
	}
}

func renderConfigWithError(w http.ResponseWriter, errMsg string) {
	cfg, _ := config.LoadConfig()
	status, _ := config.LoadStatus()
	currentTime := time.Now().Unix()
	for i := range cfg.Services {
		if i < len(status.Services) {
			_ = enrichServiceStatus(cfg.Services[i], &status.Services[i], currentTime)
		}
	}
	_ = templates.ExecuteTemplate(w, "config.html", ConfigViewData{
		Services:              cfg.Services,
		Status:                *status,
		Error:                 errMsg,
		NotificationProviders: getNotificationProviders(),
	})
}

func parseIndex(w http.ResponseWriter, r *http.Request) (int, bool) {
	idxStr := r.PathValue("index")
	idx, err := strconv.Atoi(idxStr)
	if err != nil {
		renderConfigWithError(w, "Invalid service index format")
		return 0, false
	}
	return idx, true
}

// Limits for submitted forms.
const (
	maxFormBytes     = 64 << 10 // request body of any request, enforced in Protect
	maxUsernameLen   = 128
	maxURLLen        = 2048
	maxContainersLen = 1024 // whole comma separated list
	maxStatusCodes   = 20
	quietHourLayout  = "15:04"
)

// parseForm parses the form of a request. It answers 413 if the body is over
// the limit set in Protect and 400 if it is malformed, so a handler never acts
// on a half-read form.
func parseForm(w http.ResponseWriter, r *http.Request) bool {
	err := r.ParseForm()
	if err == nil {
		return true
	}
	status := http.StatusBadRequest
	if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
		status = http.StatusRequestEntityTooLarge
	}
	http.Error(w, http.StatusText(status), status)
	return false
}

// isValidQuietHour accepts an empty value or a zero-padded 24h "HH:MM" time,
// the only form isQuietHours compares correctly.
func isValidQuietHour(v string) bool {
	if v == "" {
		return true
	}
	_, err := time.Parse(quietHourLayout, v)
	return err == nil && len(v) == len(quietHourLayout)
}

func parseStatusCodes(codesStr string) ([]int, error) {
	var codes []int
	if strings.TrimSpace(codesStr) == "" {
		return []int{200}, nil
	}
	parts := strings.Split(codesStr, ",")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			c, err := strconv.Atoi(p)
			if err != nil {
				return nil, err
			}
			if c < 100 || c > 599 || len(codes) >= maxStatusCodes {
				return nil, fmt.Errorf("invalid status code list")
			}
			codes = append(codes, c)
		}
	}
	if len(codes) == 0 {
		return []int{200}, nil
	}
	return codes, nil
}

func enrichServiceStatus(svc config.ServiceConfig, s *config.ServiceStatus, currentTime int64) []string {
	s.TimeToRestart = formatDuration(int64(svc.Interval * svc.Retries))
	if s.DownSince != nil {
		t, err := time.ParseInLocation("2006-01-02 15:04:05", *s.DownSince, time.Local)
		if err == nil {
			df := formatDuration(currentTime - t.Unix())
			s.DownFor = &df
		} else {
			errStr := "Invalid timestamp"
			s.DownFor = &errStr
		}
	}
	if s.UpSince != nil {
		t, err := time.ParseInLocation("2006-01-02 15:04:05", *s.UpSince, time.Local)
		if err == nil {
			uf := formatDuration(currentTime - t.Unix())
			s.UpFor = &uf
		} else {
			errStr := "Invalid timestamp"
			s.UpFor = &errStr
		}
	}
	return monitor.GetHistory(svc.Name)
}
