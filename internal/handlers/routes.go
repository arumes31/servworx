package handlers

import (
	"net/http"

	"github.com/arumes31/servworx/internal/auth"
)

func RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if _, ok := auth.GetSession(r); !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/config", http.StatusSeeOther)
	})

	mux.HandleFunc("GET /login", HandleLoginGET)
	mux.HandleFunc("POST /login", HandleLoginPOST)
	mux.HandleFunc("POST /logout", requireAuth(HandleLogout))
	mux.HandleFunc("GET /change_password", requireAuth(HandleChangePasswordGET))
	mux.HandleFunc("POST /change_password", requireAuth(HandleChangePasswordPOST))
	mux.HandleFunc("GET /config", requireAuth(HandleConfigGET))
	mux.HandleFunc("POST /update_service/{index}", requireAuth(HandleUpdateServicePOST))
	mux.HandleFunc("POST /add_service", requireAuth(HandleAddServicePOST))
	mux.HandleFunc("POST /force_restart/{index}", requireAuth(HandleForceRestartPOST))
	mux.HandleFunc("POST /pause_monitoring/{index}", requireAuth(HandlePauseMonitoringPOST))
	mux.HandleFunc("GET /view_logs/{index}", requireAuth(HandleViewLogsGET))

	// JSON / AJAX UX Endpoints
	mux.HandleFunc("GET /api/status", requireAuth(HandleAPIStatusGET))
	mux.HandleFunc("GET /api/logs/stream/{index}", requireAuth(HandleAPILogsStreamGET))
	mux.HandleFunc("POST /api/notifications/test", requireAuth(HandleAPINotificationTestPOST))
	mux.HandleFunc("POST /api/snooze/{index}", requireAuth(HandleAPISnoozePOST))

	// The favicon is the logo.
	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.ServeFile(w, r, "static/logo.svg")
	})

	// Static Assets Route
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))
}
