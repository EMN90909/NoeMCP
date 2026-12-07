package noemcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNoemcpAuthAndLimits(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RateLimitRPM = 3 // small limit for fast test
	srv := NewServer(cfg)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Creating tunnel without auth must fail 401
	unauth, err := http.Post(ts.URL+"/api/v1/tunnels", "application/json", bytes.NewBufferString(`{"provider":"noqeri"}`))
	if err != nil {
		t.Fatal(err)
	}
	unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", unauth.StatusCode)
	}

	// 2. Login -> token
	loginResp, err := http.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewBufferString(`{"username":"emn90909"}`))
	if err != nil {
		t.Fatal(err)
	}
	var loginData struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginData)
	loginResp.Body.Close()
	if loginData.Token == "" {
		t.Fatal("expected bearer token")
	}

	// 3. Create tunnel with --provider noqeri -> mcp.noqeri.noethric.xyz/{32 chars}/mcp
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/tunnels", bytes.NewBufferString(`{"provider":"noqeri"}`))
	req.Header.Set("Authorization", "Bearer "+loginData.Token)
	req.Header.Set("Content-Type", "application/json")
	tResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var tun Tunnel
	_ = json.NewDecoder(tResp.Body).Decode(&tun)
	tResp.Body.Close()
	if len(tun.TokenID) != 32 {
		t.Fatalf("expected 32-char token_id, got %d (%q)", len(tun.TokenID), tun.TokenID)
	}
	if !strings.HasPrefix(tun.EndpointURL, "https://mcp.noqeri.noethric.xyz/"+tun.TokenID+"/mcp") {
		t.Fatalf("unexpected endpoint: %s", tun.EndpointURL)
	}
	if tun.TTLSeconds != 7200 || tun.IdleTimeoutSec != 600 || tun.MaxRequestBytes != 262144 {
		t.Fatalf("unexpected limits: %+v", tun)
	}

	// 4. Reject >256KB payload (413)
	big := bytes.Repeat([]byte("a"), 262145)
	bigResp, err := http.Post(ts.URL+"/"+tun.TokenID+"/mcp", "application/json", bytes.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >256KB, got %d", bigResp.StatusCode)
	}

	// 5. Rate limit enforcement (429 after 3 requests)
	for i := 0; i < 2; i++ {
		r, _ := http.Post(ts.URL+"/"+tun.TokenID+"/mcp", "application/json", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on req %d, got %d", i, r.StatusCode)
		}
	}
	rlResp, _ := http.Post(ts.URL+"/"+tun.TokenID+"/mcp", "application/json", bytes.NewBufferString(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	rlResp.Body.Close()
	if rlResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limit, got %d", rlResp.StatusCode)
	}

	// 6. Kill tunnel -> 410 Gone
	kReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/v1/tunnels/"+tun.TokenID, nil)
	kReq.Header.Set("Authorization", "Bearer "+loginData.Token)
	kResp, _ := http.DefaultClient.Do(kReq)
	kResp.Body.Close()
	goneResp, _ := http.Post(ts.URL+"/"+tun.TokenID+"/mcp", "application/json", bytes.NewBufferString(`{"jsonrpc":"2.0","id":3,"method":"initialize"}`))
	goneResp.Body.Close()
	if goneResp.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 after kill, got %d", goneResp.StatusCode)
	}
}

func TestNoemcpIdleAndTTLExpiry(t *testing.T) {
	now := time.Now().UTC()
	cfg := DefaultConfig()
	srv := NewServer(cfg)
	srv.nowFn = func() time.Time { return now }
	ts := httptest.NewServer(srv)
	defer ts.Close()

	lResp, _ := http.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewBufferString(`{"username":"u1"}`))
	var l struct{ Token string }
	_ = json.NewDecoder(lResp.Body).Decode(&l)
	lResp.Body.Close()

	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/tunnels", bytes.NewBufferString(`{"domain":"custom.example.com"}`))
	req.Header.Set("Authorization", "Bearer "+l.Token)
	tr, _ := http.DefaultClient.Do(req)
	var tun Tunnel
	_ = json.NewDecoder(tr.Body).Decode(&tun)
	tr.Body.Close()
	if !strings.HasPrefix(tun.EndpointURL, "https://custom.example.com/") {
		t.Fatalf("expected custom domain, got %s", tun.EndpointURL)
	}

	// Advance clock 11 minutes -> idle timeout (10m)
	now = now.Add(11 * time.Minute)
	r, _ := http.Post(ts.URL+"/"+tun.TokenID+"/mcp", "application/json", bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	r.Body.Close()
	if r.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 idle timeout, got %d", r.StatusCode)
	}
}
