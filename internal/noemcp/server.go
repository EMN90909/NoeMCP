package noemcp

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultDomain          = "mcp.noqeri.noethric.xyz"
	DefaultTTL             = 2 * time.Hour
	DefaultIdleTimeout     = 10 * time.Minute
	DefaultRateLimitRPM    = 60
	DefaultMaxConcurrent   = 4
	DefaultMaxRequestBytes = 256 * 1024
	MCPProtocolVersion     = "2024-11-05"
)

type Config struct {
	DefaultDomain   string
	TTL             time.Duration
	IdleTimeout     time.Duration
	RateLimitRPM    int
	MaxConcurrent   int
	MaxRequestBytes int64
	RequireMCPAuth  bool
	AllowInsecureLogin bool
	TLSCertDir      string
	TLSDomains      []string
	SupabaseURL     string
	SupabaseAnonKey string
	SupabaseKey     string
}

func DefaultConfig() Config {
	var domains []string
	if d := os.Getenv("NOEMCP_TLS_DOMAINS"); d != "" {
		domains = strings.Split(d, ",")
	}
	reqAuth := true
	if v := os.Getenv("NOEMCP_REQUIRE_MCP_AUTH"); strings.EqualFold(v, "false") || v == "0" {
		reqAuth = false
	}
	return Config{
		DefaultDomain:   DefaultDomain,
		TTL:             DefaultTTL,
		IdleTimeout:     DefaultIdleTimeout,
		RateLimitRPM:    DefaultRateLimitRPM,
		MaxConcurrent:   DefaultMaxConcurrent,
		MaxRequestBytes: DefaultMaxRequestBytes,
		RequireMCPAuth:  reqAuth,
		AllowInsecureLogin: strings.EqualFold(os.Getenv("NOEMCP_ALLOW_INSECURE_LOGIN"), "true"),
		TLSCertDir:      os.Getenv("NOEMCP_TLS_CERT_DIR"),
		TLSDomains:      domains,
		SupabaseURL:     strings.TrimRight(os.Getenv("SUPABASE_URL"), "/"),
		SupabaseAnonKey: os.Getenv("SUPABASE_ANON_KEY"),
		SupabaseKey:     os.Getenv("SUPABASE_SERVICE_ROLE_KEY"),
	}
}

type tokenRecord struct {
	Username  string
	UserID    string
	Email     string
	HashHex   string
	ExpiresAt time.Time
}

type deviceSession struct {
	DeviceCode string
	UserCode   string
	Username   string
	Approved   bool
	ExpiresAt  time.Time
}

type pendingRPC struct {
	ID      string
	Payload []byte
	ReplyCh chan []byte
}

type Tunnel struct {
	TokenID         string    `json:"token_id"`
	Username        string    `json:"username"`
	Provider        string    `json:"provider"`
	Domain          string    `json:"domain"`
	EndpointURL     string    `json:"endpoint_url"`
	TTLSeconds      int64     `json:"ttl_seconds"`
	RateLimitRPM    int       `json:"rate_limit_rpm"`
	MaxConcurrent   int       `json:"max_concurrent"`
	IdleTimeoutSec  int64     `json:"idle_timeout_seconds"`
	MaxRequestBytes int64     `json:"max_request_bytes"`
	RequireAuth     bool      `json:"require_auth"`
	State           string    `json:"state"`
	CreatedAt       time.Time `json:"created_at"`
	LastActiveAt    time.Time `json:"last_active_at"`
	ExpiresAt       time.Time `json:"expires_at"`

	mu        sync.Mutex
	inFlight  atomic.Int64
	reqTimes  []time.Time
	queue     chan *pendingRPC
	pending   map[string]*pendingRPC
	sdkOnline atomic.Bool
	logLevel  string
	semaphore chan struct{}
	lastPoll atomic.Int64
}

type Server struct {
	cfg     Config
	tlsMgr  *AutoTLSManager
	mu      sync.RWMutex
	tokens  map[string]tokenRecord   // sha256(token) -> record
	devices map[string]*deviceSession // device_code -> session
	tunnels map[string]*Tunnel
	mux     *http.ServeMux
	nowFn   func() time.Time
}

func NewServer(cfg Config) *Server {
	if cfg.DefaultDomain == "" {
		cfg.DefaultDomain = DefaultDomain
	}
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultTTL
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = DefaultIdleTimeout
	}
	if cfg.RateLimitRPM <= 0 {
		cfg.RateLimitRPM = DefaultRateLimitRPM
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = DefaultMaxConcurrent
	}
	if cfg.MaxRequestBytes <= 0 {
		cfg.MaxRequestBytes = DefaultMaxRequestBytes
	}
	s := &Server{
		cfg:     cfg,
		tlsMgr:  NewAutoTLSManager(cfg.TLSCertDir, cfg.TLSDomains),
		tokens:  make(map[string]tokenRecord),
		devices: make(map[string]*deviceSession),
		tunnels: make(map[string]*Tunnel),
		mux:     http.NewServeMux(),
		nowFn:   time.Now,
	}
	s.routes()
	return s
}

func (s *Server) TLSManager() *AutoTLSManager { return s.tlsMgr }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.tlsMgr != nil && s.tlsMgr.HTTPChallengeHandler(w, r) {
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/auth/verify", s.handleVerifyPage)
	s.mux.HandleFunc("/api/v1/auth/login", s.handleLogin)
	s.mux.HandleFunc("/api/v1/auth/supabase/start", s.handleSupabaseOTPStart)
	s.mux.HandleFunc("/api/v1/auth/supabase/verify", s.handleSupabaseOTPVerify)
	s.mux.HandleFunc("/api/v1/auth/supabase", s.handleSupabaseExchange)
	s.mux.HandleFunc("/api/v1/auth/device", s.handleDeviceStart)
	s.mux.HandleFunc("/api/v1/auth/device/approve", s.handleDeviceApprove)
	s.mux.HandleFunc("/api/v1/auth/device/token", s.handleDeviceToken)
	s.mux.HandleFunc("/api/v1/auth/whoami", s.handleWhoAmI)
	s.mux.HandleFunc("/api/v1/auth/revoke", s.handleRevoke)
	s.mux.HandleFunc("/api/v1/tunnels", s.handleTunnels)
	s.mux.HandleFunc("/api/v1/tunnels/", s.handleTunnelControl)
	s.mux.HandleFunc("/", s.handleMCPDispatch)
}

func secureCode32() (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, 32)
	for i, b := range raw {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	return string(out), nil
}

func hashTokenHex(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

func secureToken() (string, string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	tok := "noemcp_" + hex.EncodeToString(raw)
	return tok, hashTokenHex(tok), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRPCError(w http.ResponseWriter, httpStatus int, id any, rpcCode int, msg string) {
	writeJSON(w, httpStatus, map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"error":   map[string]any{"code": rpcCode, "message": msg},
	})
}

func (s *Server) authenticate(r *http.Request) (string, string, bool) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return "", "", false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	if tok == "" {
		return "", "", false
	}
	h := hashTokenHex(tok)
	now := s.nowFn().UTC()
	s.mu.RLock()
	rec, ok := s.tokens[h]
	s.mu.RUnlock()
	if !ok || (!rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt)) {
		return "", "", false
	}
	if subtle.ConstantTimeCompare([]byte(h), []byte(rec.HashHex)) != 1 {
		return "", "", false
	}
	return rec.Username, h, true
}

func (s *Server) issueTokenLocked(username string) (string, string, error) {
	return s.issueTokenForUserLocked(username, "", "")
}

func (s *Server) issueTokenForUserLocked(username, userID, email string) (string, string, error) {
	tok, h, err := secureToken()
	if err != nil {
		return "", "", err
	}
	s.tokens[h] = tokenRecord{
		Username:  username,
		UserID:    userID,
		Email:     email,
		HashHex:   h,
		ExpiresAt: s.nowFn().UTC().Add(30 * 24 * time.Hour),
	}
	return tok, h, nil
}

type supabaseUser struct {
	ID    string `json:"id"`
	Email string `json:"email"`
}

func (s *Server) verifySupabaseToken(accessToken string) (supabaseUser, bool) {
	if s.cfg.SupabaseURL == "" || s.cfg.SupabaseAnonKey == "" || strings.TrimSpace(accessToken) == "" {
		return supabaseUser{}, false
	}
	req, err := http.NewRequest(http.MethodGet, s.cfg.SupabaseURL+"/auth/v1/user", nil)
	if err != nil {
		return supabaseUser{}, false
	}
	req.Header.Set("apikey", s.cfg.SupabaseAnonKey)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(accessToken))
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		return supabaseUser{}, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return supabaseUser{}, false
	}
	var user supabaseUser
	if json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&user) != nil || strings.TrimSpace(user.ID) == "" {
		return supabaseUser{}, false
	}
	return user, true
}

func (s *Server) handleSupabaseExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	accessToken := ""
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
		accessToken = strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	} else {
		var body struct { AccessToken string `json:"access_token"` }
		_ = json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&body)
		accessToken = body.AccessToken
	}
	user, ok := s.verifySupabaseToken(accessToken)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid Supabase access token"})
		return
	}
	s.mu.Lock()
	tok, hash, err := s.issueTokenForUserLocked(user.ID, user.ID, user.Email)
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token generation failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "token": tok, "token_hash": hash, "user_id": user.ID,
		"email": user.Email, "token_type": "Bearer", "expires_in": 30 * 24 * 60 * 60,
	})
}

func (s *Server) supabaseJSON(path string, body any) (map[string]any, int, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequest(http.MethodPost, s.cfg.SupabaseURL+path, bytes.NewReader(data))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("apikey", s.cfg.SupabaseAnonKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&out)
	return out, resp.StatusCode, nil
}

func validEmail(email string) bool {
	return len(email) >= 3 && len(email) <= 320 && strings.Contains(email, "@") &&
		!strings.ContainsAny(email, "\\\"\\r\\n")
}

func (s *Server) handleSupabaseOTPStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct{ Email string `json:"email"` }
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil || !validEmail(strings.TrimSpace(req.Email)) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid email is required"})
		return
	}
	_, status, err := s.supabaseJSON("/auth/v1/otp", map[string]string{"email": strings.TrimSpace(req.Email)})
	if err != nil || status < 200 || status >= 300 {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Supabase sign-in could not be started"})
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "message": "verification code sent"})
}

func (s *Server) handleSupabaseOTPVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Email string `json:"email"`
		Code  string `json:"code"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil || !validEmail(strings.TrimSpace(req.Email)) || len(strings.TrimSpace(req.Code)) < 4 || len(strings.TrimSpace(req.Code)) > 32 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "valid email and verification code are required"})
		return
	}
	out, status, err := s.supabaseJSON("/auth/v1/verify", map[string]string{
		"type": "email", "email": strings.TrimSpace(req.Email), "token": strings.TrimSpace(req.Code),
	})
	if err != nil || status < 200 || status >= 300 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "verification failed"})
		return
	}
	accessToken, _ := out["access_token"].(string)
	user, ok := s.verifySupabaseToken(accessToken)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Supabase verification failed"})
		return
	}
	s.mu.Lock()
	tok, hash, err := s.issueTokenForUserLocked(user.ID, user.ID, user.Email)
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token generation failed"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "token": tok, "token_hash": hash, "user_id": user.ID,
		"email": user.Email, "token_type": "Bearer", "expires_in": 30 * 24 * 60 * 60,
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"service":           "noemcp",
		"protocol_version":  MCPProtocolVersion,
		"domain":            s.cfg.DefaultDomain,
		"auto_tls":          true,
		"require_mcp_auth":  s.cfg.RequireMCPAuth,
		"ttl_seconds":       int64(s.cfg.TTL.Seconds()),
		"rate_limit_rpm":    s.cfg.RateLimitRPM,
		"max_concurrent":    s.cfg.MaxConcurrent,
		"idle_timeout_sec":  int64(s.cfg.IdleTimeout.Seconds()),
		"max_request_bytes": s.cfg.MaxRequestBytes,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !s.cfg.AllowInsecureLogin {
		writeJSON(w, http.StatusNotImplemented, map[string]string{"error": "passwordless login is disabled; use the device authorization flow"})
		return
	}
	var req struct {
		Username string `json:"username"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	user := strings.TrimSpace(req.Username)
	if user == "" {
		user = "noqeri-dev"
	}
	s.mu.Lock()
	tok, hash, err := s.issueTokenLocked(user)
	s.mu.Unlock()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token generation failed"})
		return
	}
	if s.cfg.SupabaseURL != "" && s.cfg.SupabaseKey != "" {
		go s.syncUserSupabase(user, hash)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"username":   user,
		"token":      tok,
		"token_hash": hash,
	})
}

func (s *Server) handleDeviceStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Username string `json:"username"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	user := strings.TrimSpace(req.Username)
	if user == "" {
		user = "noqeri-dev"
	}
	devCode, _ := secureCode32()
	userCode := strings.ToUpper(devCode[:4] + "-" + devCode[4:8])
	s.mu.Lock()
	s.devices[devCode] = &deviceSession{
		DeviceCode: devCode,
		UserCode:   userCode,
		Username:   user,
		ExpiresAt:  s.nowFn().UTC().Add(10 * time.Minute),
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code":      devCode,
		"user_code":        userCode,
		"verification_uri": fmt.Sprintf("https://%s/auth/verify?code=%s", s.cfg.DefaultDomain, userCode),
		"expires_in":       600,
	})
}

func (s *Server) handleVerifyPage(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "<!doctype html><html><body><h1>Authorize Noqeri SDK</h1><p>Code: <strong>%s</strong></p></body></html>", strings.ReplaceAll(code, "<", "&lt;"))
}

func (s *Server) handleDeviceApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		UserCode string `json:"user_code"`
		Username string `json:"username"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.devices {
		if strings.EqualFold(d.UserCode, strings.TrimSpace(req.UserCode)) {
			d.Approved = true
			if strings.TrimSpace(req.Username) != "" {
				d.Username = strings.TrimSpace(req.Username)
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": d.Username})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "invalid user_code"})
}

func (s *Server) handleDeviceToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		DeviceCode string `json:"device_code"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[strings.TrimSpace(req.DeviceCode)]
	if !ok || s.nowFn().UTC().After(d.ExpiresAt) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expired_token"})
		return
	}
	if !d.Approved {
		writeJSON(w, http.StatusAccepted, map[string]string{"error": "authorization_pending"})
		return
	}
	tok, hash, err := s.issueTokenLocked(d.Username)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token error"})
		return
	}
	delete(s.devices, d.DeviceCode)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"token":      tok,
		"token_hash": hash,
		"username":   d.Username,
		"token_type": "Bearer",
	})
}

func (s *Server) handleWhoAmI(w http.ResponseWriter, r *http.Request) {
	user, hash, ok := s.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true, "username": user, "token_hash": hash})
}

func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	_, hash, ok := s.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	s.mu.Lock()
	delete(s.tokens, hash)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "revoked": true})
}

func (s *Server) syncUserSupabase(username, hash string) {
	body, _ := json.Marshal(map[string]any{"username": username, "token_hash": hash})
	req, err := http.NewRequest(http.MethodPost, s.cfg.SupabaseURL+"/rest/v1/users", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+s.cfg.SupabaseKey)
	req.Header.Set("apikey", s.cfg.SupabaseKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Profile", "noemcp")
	req.Header.Set("Prefer", "resolution=merge-duplicates")
	_, _ = (&http.Client{Timeout: 5 * time.Second}).Do(req)
}

func (s *Server) handleTunnels(w http.ResponseWriter, r *http.Request) {
	user, _, ok := s.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required: run `noqeri mcp --login`"})
		return
	}
	if r.Method == http.MethodGet {
		s.mu.RLock()
		var list []Tunnel
		for _, t := range s.tunnels {
			if t.Username == user {
				list = append(list, t.snapshot())
			}
		}
		s.mu.RUnlock()
		writeJSON(w, http.StatusOK, map[string]any{"tunnels": list})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Provider string `json:"provider"`
		Domain   string `json:"domain"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	provider := strings.ToLower(strings.TrimSpace(req.Provider))
	domain := strings.TrimSpace(req.Domain)
	if domain != "" {
		if provider == "" {
			provider = "custom"
		}
		if s.tlsMgr != nil {
			s.tlsMgr.AllowDomain(domain)
		}
	} else {
		provider = "noqeri"
		domain = s.cfg.DefaultDomain
	}

	code32, err := secureCode32()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to generate 32-byte tunnel code"})
		return
	}
	now := s.nowFn().UTC()
	endpoint := fmt.Sprintf("https://%s/%s/mcp", domain, code32)
	t := &Tunnel{
		TokenID:         code32,
		Username:        user,
		Provider:        provider,
		Domain:          domain,
		EndpointURL:     endpoint,
		TTLSeconds:      int64(s.cfg.TTL.Seconds()),
		RateLimitRPM:    s.cfg.RateLimitRPM,
		MaxConcurrent:   s.cfg.MaxConcurrent,
		IdleTimeoutSec:  int64(s.cfg.IdleTimeout.Seconds()),
		MaxRequestBytes: s.cfg.MaxRequestBytes,
		RequireAuth:     s.cfg.RequireMCPAuth,
		State:           "active",
		CreatedAt:       now,
		LastActiveAt:    now,
		ExpiresAt:       now.Add(s.cfg.TTL),
		queue:           make(chan *pendingRPC, 32),
		pending:         make(map[string]*pendingRPC),
		logLevel:        "info",
		semaphore:       make(chan struct{}, s.cfg.MaxConcurrent),
	}
	t.lastPoll.Store(now.UnixNano())
	s.mu.Lock()
	s.tunnels[code32] = t
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) handleTunnelControl(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/tunnels/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]
	s.mu.RLock()
	t, ok := s.tunnels[id]
	s.mu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}

	user, _, authed := s.authenticate(r)
	if !authed || user != t.Username {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}

	if len(parts) == 1 {
		if r.Method == http.MethodDelete {
			t.mu.Lock()
			t.State = "killed"
			t.mu.Unlock()
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "killed"})
			return
		}
		writeJSON(w, http.StatusOK, t.snapshot())
		return
	}

	switch parts[1] {
	case "status":
		writeJSON(w, http.StatusOK, t.snapshot())
	case "poll":
		if !s.tunnelUsable(t) {
			writeJSON(w, http.StatusGone, map[string]string{"error": "tunnel expired or killed"})
			return
		}
		t.sdkOnline.Store(true)
		t.lastPoll.Store(s.nowFn().UTC().UnixNano())
		select {
		case item := <-t.queue:
			writeJSON(w, http.StatusOK, map[string]any{
				"has_request": true,
				"request_id":  item.ID,
				"payload":     json.RawMessage(item.Payload),
			})
		case <-time.After(150 * time.Millisecond):
			writeJSON(w, http.StatusOK, map[string]any{"has_request": false})
		}
	case "reply":
		var resp struct {
			RequestID string          `json:"request_id"`
			Payload   json.RawMessage `json:"payload"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, s.cfg.MaxRequestBytes)).Decode(&resp); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid reply"})
			return
		}
		t.mu.Lock()
		p, found := t.pending[resp.RequestID]
		if found {
			delete(t.pending, resp.RequestID)
		}
		t.mu.Unlock()
		if found {
			p.ReplyCh <- resp.Payload
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) handleMCPDispatch(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 2 || parts[1] != "mcp" {
		http.NotFound(w, r)
		return
	}
	id := parts[0]
	s.mu.RLock()
	t, ok := s.tunnels[id]
	s.mu.RUnlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown MCP tunnel"})
		return
	}
	if r.Method != http.MethodPost && r.Method != http.MethodGet && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, POST, DELETE")
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	if t.RequireAuth {
		user, _, authed := s.authenticate(r)
		if !authed || user != t.Username {
			w.Header().Set("WWW-Authenticate", `Bearer realm="NoeMCP"`)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Bearer token authentication required for MCP endpoint"})
			return
		}
	}

	now := s.nowFn().UTC()
	t.mu.Lock()
	if t.State == "killed" {
		t.mu.Unlock()
		writeJSON(w, http.StatusGone, map[string]string{"error": "tunnel killed"})
		return
	}
	if now.After(t.ExpiresAt) {
		t.State = "expired"
		t.mu.Unlock()
		writeJSON(w, http.StatusGone, map[string]string{"error": "tunnel expired (2h TTL)"})
		return
	}
	if now.Sub(t.LastActiveAt) > s.cfg.IdleTimeout {
		t.State = "expired"
		t.mu.Unlock()
		writeJSON(w, http.StatusGone, map[string]string{"error": "tunnel expired (10m idle timeout)"})
		return
	}

	// Streamable HTTP MCP: DELETE terminates tunnel session
	if r.Method == http.MethodDelete {
		t.State = "killed"
		t.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "state": "killed"})
		return
	}

	// Sliding 1-minute rate limit (60 req/min)
	cutoff := now.Add(-1 * time.Minute)
	kept := t.reqTimes[:0]
	for _, ts := range t.reqTimes {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= s.cfg.RateLimitRPM {
		t.reqTimes = kept
		t.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate limit exceeded (60 req/min)"})
		return
	}
	t.reqTimes = append(kept, now)
	t.LastActiveAt = now
	t.mu.Unlock()

	w.Header().Set("Mcp-Session-Id", t.TokenID)
	w.Header().Set("MCP-Protocol-Version", MCPProtocolVersion)

	// Streamable HTTP MCP: GET opens SSE stream
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /%s/mcp\n\n", t.TokenID)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		return
	}

	select {
	case t.semaphore <- struct{}{}:
		defer func() { <-t.semaphore }()
	case <-r.Context().Done():
		return
	default:
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "concurrent request limit exceeded"})
		return
	}
	t.inFlight.Add(1)
	defer t.inFlight.Add(-1)

	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request exceeds 256KB limit"})
		return
	}

	// Forward to connected local Noqeri SDK worker if online
	if t.sdkOnline.Load() && time.Since(time.Unix(0, t.lastPoll.Load())) > 30*time.Second {
		t.sdkOnline.Store(false)
	}
	if t.sdkOnline.Load() {
		reqID, _ := secureCode32()
		p := &pendingRPC{ID: reqID, Payload: body, ReplyCh: make(chan []byte, 1)}
		t.mu.Lock()
		t.pending[reqID] = p
		t.mu.Unlock()
		select {
		case t.queue <- p:
		default:
			t.mu.Lock()
			delete(t.pending, reqID)
			t.mu.Unlock()
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "tunnel queue full"})
			return
		}
		select {
		case reply := <-p.ReplyCh:
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(reply)
			return
		case <-time.After(10 * time.Second):
			t.mu.Lock()
			delete(t.pending, reqID)
			t.mu.Unlock()
			writeJSON(w, http.StatusGatewayTimeout, map[string]string{"error": "SDK tunnel timeout"})
			return
		}
	}

	// Compliant MCP JSON-RPC 2.0 handler
	var rpc struct {
		JSONRPC string         `json:"jsonrpc"`
		ID      any            `json:"id"`
		Method  string         `json:"method"`
		Params  map[string]any `json:"params"`
	}
	if err := json.Unmarshal(body, &rpc); err != nil {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "Parse error")
		return
	}
	if rpc.JSONRPC != "2.0" || strings.TrimSpace(rpc.Method) == "" {
		writeRPCError(w, http.StatusBadRequest, rpc.ID, -32600, "Invalid Request: expected jsonrpc 2.0 and method")
		return
	}
	// Notifications have no id -> 202 Accepted
	if rpc.ID == nil && strings.HasPrefix(rpc.Method, "notifications/") {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch rpc.Method {
	case "initialize":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"protocolVersion": MCPProtocolVersion,
				"serverInfo":      map[string]any{"name": "noemcp", "version": "0.1.5.6"},
				"capabilities": map[string]any{
					"tools":     map[string]any{"listChanged": false},
					"resources": map[string]any{"subscribe": false, "listChanged": false},
					"prompts":   map[string]any{"listChanged": false},
					"logging":   map[string]any{},
				},
				"instructions": "Use Noqeri SDK tools to check, build, and run .noqeri programs.",
			},
		})
	case "ping":
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": map[string]any{}})
	case "tools/list":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"tools": []map[string]any{
					{
						"name":        "noqeri_version",
						"description": "Return Noqeri compiler & ABI version",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
					},
					{
						"name":        "noqeri_check",
						"description": "Type-check and verify a Noqeri source file",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []string{"path"}},
					},
					{
						"name":        "noqeri_run",
						"description": "Execute a Noqeri program",
						"inputSchema": map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}}, "required": []string{"path"}},
					},
				},
			},
		})
	case "tools/call":
		name, _ := rpc.Params["name"].(string)
		if name == "" {
			writeRPCError(w, http.StatusBadRequest, rpc.ID, -32602, "Invalid params: missing tool name")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"content": []map[string]any{{"type": "text", "text": fmt.Sprintf("executed %s via NoeMCP", name)}},
				"isError": false,
			},
		})
	case "resources/list":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"resources": []map[string]any{
					{"uri": "noqeri://project.nqon", "name": "Noqeri Manifest", "mimeType": "text/plain"},
				},
			},
		})
	case "prompts/list":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"prompts": []map[string]any{
					{"name": "noqeri_review", "description": "Audit Noqeri ownership/leash and SIMD usage"},
				},
			},
		})
	case "logging/setLevel":
		lvl, _ := rpc.Params["level"].(string)
		if lvl != "" {
			t.mu.Lock()
			t.logLevel = lvl
			t.mu.Unlock()
		}
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": map[string]any{}})
	default:
		writeRPCError(w, http.StatusNotFound, rpc.ID, -32601, "Method not found: "+rpc.Method)
	}
}

func (s *Server) tunnelUsable(t *Tunnel) bool {
	now := s.nowFn().UTC()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.State != "active" {
		return false
	}
	if now.After(t.ExpiresAt) || now.Sub(t.LastActiveAt) > s.cfg.IdleTimeout {
		t.State = "expired"
		return false
	}
	t.LastActiveAt = now
	return true
}

func (t *Tunnel) snapshot() Tunnel {
	t.mu.Lock()
	defer t.mu.Unlock()
	return Tunnel{
		TokenID: t.TokenID, Username: t.Username, Provider: t.Provider,
		Domain: t.Domain, EndpointURL: t.EndpointURL, TTLSeconds: t.TTLSeconds,
		RateLimitRPM: t.RateLimitRPM, MaxConcurrent: t.MaxConcurrent,
		IdleTimeoutSec: t.IdleTimeoutSec, MaxRequestBytes: t.MaxRequestBytes,
		RequireAuth: t.RequireAuth, State: t.State, CreatedAt: t.CreatedAt,
		LastActiveAt: t.LastActiveAt, ExpiresAt: t.ExpiresAt,
	}
}
