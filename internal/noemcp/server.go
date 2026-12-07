package noemcp

import (
	"crypto/rand"
	"crypto/sha256"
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
)

type Config struct {
	DefaultDomain   string
	TTL             time.Duration
	IdleTimeout     time.Duration
	RateLimitRPM    int
	MaxConcurrent   int
	MaxRequestBytes int64
	SupabaseURL     string
	SupabaseKey     string
}

func DefaultConfig() Config {
	return Config{
		DefaultDomain:   DefaultDomain,
		TTL:             DefaultTTL,
		IdleTimeout:     DefaultIdleTimeout,
		RateLimitRPM:    DefaultRateLimitRPM,
		MaxConcurrent:   DefaultMaxConcurrent,
		MaxRequestBytes: DefaultMaxRequestBytes,
		SupabaseURL:     strings.TrimRight(os.Getenv("SUPABASE_URL"), "/"),
		SupabaseKey:     os.Getenv("SUPABASE_SERVICE_ROLE_KEY"),
	}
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
	State           string    `json:"state"`
	CreatedAt       time.Time `json:"created_at"`
	LastActiveAt    time.Time `json:"last_active_at"`
	ExpiresAt       time.Time `json:"expires_at"`

	mu         sync.Mutex
	inFlight   atomic.Int64
	reqTimes   []time.Time
	queue      chan *pendingRPC
	pending    map[string]*pendingRPC
	sdkOnline  atomic.Bool
}

type Server struct {
	cfg     Config
	mu      sync.RWMutex
	tokens  map[string]string // bearerToken -> username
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
		tokens:  make(map[string]string),
		tunnels: make(map[string]*Tunnel),
		mux:     http.NewServeMux(),
		nowFn:   time.Now,
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("/health", s.handleHealth)
	s.mux.HandleFunc("/api/v1/auth/login", s.handleLogin)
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

func secureToken() (string, string, error) {
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", "", err
	}
	tok := "noemcp_" + hex.EncodeToString(raw)
	sum := sha256.Sum256([]byte(tok))
	return tok, hex.EncodeToString(sum[:]), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) authenticate(r *http.Request) (string, bool) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	s.mu.RLock()
	defer s.mu.RUnlock()
	user, ok := s.tokens[tok]
	return user, ok
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"service":           "noemcp",
		"domain":            s.cfg.DefaultDomain,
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
	var req struct {
		Username string `json:"username"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	user := strings.TrimSpace(req.Username)
	if user == "" {
		user = "noqeri-dev"
	}
	tok, hash, err := secureToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "token generation failed"})
		return
	}
	s.mu.Lock()
	s.tokens[tok] = user
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"username":   user,
		"token":      tok,
		"token_hash": hash,
	})
}

func (s *Server) handleTunnels(w http.ResponseWriter, r *http.Request) {
	user, ok := s.authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required: run `noqeri mcp --login`"})
		return
	}
	if r.Method == http.MethodGet {
		s.mu.RLock()
		var list []*Tunnel
		for _, t := range s.tunnels {
			if t.Username == user {
				list = append(list, t)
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
		State:           "active",
		CreatedAt:       now,
		LastActiveAt:    now,
		ExpiresAt:       now.Add(s.cfg.TTL),
		queue:           make(chan *pendingRPC, 32),
		pending:         make(map[string]*pendingRPC),
	}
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

	user, authed := s.authenticate(r)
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
		writeJSON(w, http.StatusOK, t)
		return
	}

	switch parts[1] {
	case "status":
		writeJSON(w, http.StatusOK, t)
	case "poll":
		t.sdkOnline.Store(true)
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

	// Concurrent limit (4 concurrent requests)
	cur := t.inFlight.Add(1)
	defer t.inFlight.Add(-1)
	if cur > int64(s.cfg.MaxConcurrent) {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "concurrent request limit exceeded (max 4)"})
		return
	}

	// Max request size (256 KB)
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request exceeds 256KB limit"})
		return
	}

	// If local SDK client is connected via /poll, forward to it; else handle built-in MCP JSON-RPC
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

	// Direct MCP JSON-RPC 2.0 handler
	var rpc struct {
		JSONRPC string         `json:"jsonrpc"`
		ID      any            `json:"id"`
		Method  string         `json:"method"`
		Params  map[string]any `json:"params"`
	}
	if err := json.Unmarshal(body, &rpc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON-RPC payload"})
		return
	}
	switch rpc.Method {
	case "initialize":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"protocolVersion": "2024-11-05",
				"serverInfo":      map[string]any{"name": "noemcp", "version": "0.1.5.6"},
				"capabilities":    map[string]any{"tools": map[string]any{}},
			},
		})
	case "tools/list":
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"tools": []map[string]any{
					{"name": "noqeri_version", "description": "Return Noqeri SDK version and ABI"},
					{"name": "noqeri_check", "description": "Type-check and verify a Noqeri source snippet"},
					{"name": "noqeri_run", "description": "Execute a Noqeri program"},
				},
			},
		})
	default:
		writeJSON(w, http.StatusOK, map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result":  map[string]any{"ok": true, "tunnel": t.TokenID, "method": rpc.Method},
		})
	}
}
