package noemcp

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPasswordlessLoginDisabledByDefault(t *testing.T) {
	srv := NewServer(DefaultConfig())
	ts := httptest.NewServer(srv)
	defer ts.Close()
	resp, err := http.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewBufferString(`{"username":"attacker"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected insecure login to be disabled, got %d", resp.StatusCode)
	}
}

func TestSupabaseCloudAuthValidatesRequests(t *testing.T) {
	cfg := DefaultConfig()
	cfg.SupabaseURL = "https://supabase.invalid"
	cfg.SupabaseAnonKey = "public-test-key"
	srv := NewServer(cfg)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/api/v1/auth/supabase/start", "application/json", bytes.NewBufferString(`{"email":"not-an-email"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected invalid email to be rejected, got %d", resp.StatusCode)
	}

	resp, err = http.Post(ts.URL+"/api/v1/auth/supabase/verify", "application/json", bytes.NewBufferString(`{"email":"user@example.com","code":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected short code to be rejected, got %d", resp.StatusCode)
	}
}

func TestHostedAuthSessionChallengePolling(t *testing.T) {
	cfg := DefaultConfig()
	cfg.DefaultDomain = "noemcp-tunnel.onrender.com"
	srv := NewServer(cfg)
	ts := httptest.NewServer(srv)
	defer ts.Close()
	verifier := "test-verifier-with-enough-entropy-1234567890"
	digest := sha256.Sum256([]byte(verifier))
	initBody := `{"challenge":"` + hex.EncodeToString(digest[:]) + `"}`
	resp, err := http.Post(ts.URL+"/api/v1/auth/init", "application/json", bytes.NewBufferString(initBody))
	if err != nil {
		t.Fatal(err)
	}
	var session struct{ SessionID string `json:"session_id"`; LoginURL string `json:"login_url"` }
	_ = json.NewDecoder(resp.Body).Decode(&session)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || session.SessionID == "" || !strings.Contains(session.LoginURL, "/auth/"+session.SessionID) {
		t.Fatalf("invalid hosted auth init response: status=%d session=%+v", resp.StatusCode, session)
	}

	pending, err := http.Post(ts.URL+"/api/v1/auth/poll", "application/json", bytes.NewBufferString(`{"session_id":"`+session.SessionID+`","verifier":"`+verifier+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	var pendingBody map[string]any
	_ = json.NewDecoder(pending.Body).Decode(&pendingBody)
	pending.Body.Close()
	if pendingBody["status"] != "pending" {
		t.Fatalf("expected pending status, got %+v", pendingBody)
	}

	srv.mu.Lock()
	srv.authSessions[session.SessionID].Approved = true
	srv.authSessions[session.SessionID].User = supabaseUser{ID: "user-123", Email: "user@example.com"}
	srv.mu.Unlock()
	complete, err := http.Post(ts.URL+"/api/v1/auth/poll", "application/json", bytes.NewBufferString(`{"session_id":"`+session.SessionID+`","verifier":"`+verifier+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	var completeBody map[string]any
	_ = json.NewDecoder(complete.Body).Decode(&completeBody)
	complete.Body.Close()
	if completeBody["status"] != "complete" || !strings.HasPrefix(completeBody["token"].(string), "nq_live_") {
		t.Fatalf("expected completed nq_live token, got %+v", completeBody)
	}
}

func TestDeviceFlowAndBearerAuthMCP(t *testing.T) {
	cfg := DefaultConfig()
	cfg.RequireMCPAuth = true
	cfg.AllowInsecureLogin = true
	srv := NewServer(cfg)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	// 1. Device Flow SDK Login
	devResp, err := http.Post(ts.URL+"/api/v1/auth/device", "application/json", bytes.NewBufferString(`{"username":"emn90909"}`))
	if err != nil {
		t.Fatal(err)
	}
	var dev struct {
		DeviceCode string `json:"device_code"`
		UserCode   string `json:"user_code"`
	}
	_ = json.NewDecoder(devResp.Body).Decode(&dev)
	devResp.Body.Close()
	if dev.DeviceCode == "" || dev.UserCode == "" {
		t.Fatalf("expected device_code and user_code, got %+v", dev)
	}

	// Approve user_code
	appResp, _ := http.Post(ts.URL+"/api/v1/auth/device/approve", "application/json",
		bytes.NewBufferString(`{"user_code":"`+dev.UserCode+`","username":"emn90909"}`))
	appResp.Body.Close()

	// Exchange for bearer token
	tokResp, _ := http.Post(ts.URL+"/api/v1/auth/device/token", "application/json",
		bytes.NewBufferString(`{"device_code":"`+dev.DeviceCode+`"}`))
	var tokData struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokData)
	tokResp.Body.Close()
	if !strings.HasPrefix(tokData.Token, "noemcp_") {
		t.Fatalf("expected noemcp_ bearer token, got %q", tokData.Token)
	}

	// 2. Create tunnel
	tReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/tunnels", bytes.NewBufferString(`{"provider":"noqeri"}`))
	tReq.Header.Set("Authorization", "Bearer "+tokData.Token)
	tResp, _ := http.DefaultClient.Do(tReq)
	var tun Tunnel
	_ = json.NewDecoder(tResp.Body).Decode(&tun)
	tResp.Body.Close()
	if len(tun.TokenID) != 32 {
		t.Fatalf("expected 32-char token_id, got %d", len(tun.TokenID))
	}

	// 3. Unauthenticated MCP request must fail 401
	unauthMCP, _ := http.Post(ts.URL+"/"+tun.TokenID+"/mcp", "application/json",
		bytes.NewBufferString(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
	unauthMCP.Body.Close()
	if unauthMCP.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated MCP call, got %d", unauthMCP.StatusCode)
	}

	// 4. Authenticated MCP 2024-11-05 compliance checks
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":5,"method":"prompts/list"}`,
	} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/"+tun.TokenID+"/mcp", bytes.NewBufferString(body))
		req.Header.Set("Authorization", "Bearer "+tokData.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("MCP %s returned %d", body, resp.StatusCode)
		}
		if resp.Header.Get("Mcp-Session-Id") != tun.TokenID {
			t.Fatalf("missing Mcp-Session-Id header")
		}
	}

	// 5. SSE GET /{id}/mcp
	sseReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/"+tun.TokenID+"/mcp", nil)
	sseReq.Header.Set("Authorization", "Bearer "+tokData.Token)
	sseResp, _ := http.DefaultClient.Do(sseReq)
	sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("expected SSE 200, got %d (%s)", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}
}

func TestPaidPlanLimitsAndPersistentTunnel(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AllowInsecureLogin = true
	srv := NewServer(cfg)
	ts := httptest.NewServer(srv)
	defer ts.Close()

	login, err := http.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewBufferString(`{"username":"paid-user"}`))
	if err != nil { t.Fatal(err) }
	var loginBody struct{ Token string `json:"token"` }
	_ = json.NewDecoder(login.Body).Decode(&loginBody); login.Body.Close()
	if loginBody.Token == "" { t.Fatal("expected login token") }

	srv.mu.Lock()
	srv.accounts["paid-user"].Plan = "pro"
	srv.mu.Unlock()
	create := func() (Tunnel, int) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/tunnels", bytes.NewBufferString(`{"provider":"noqeri"}`))
		req.Header.Set("Authorization", "Bearer "+loginBody.Token)
		resp, err := http.DefaultClient.Do(req); if err != nil { t.Fatal(err) }
		defer resp.Body.Close()
		var tunnel Tunnel; _ = json.NewDecoder(resp.Body).Decode(&tunnel)
		return tunnel, resp.StatusCode
	}
	proTunnel, status := create()
	if status != http.StatusCreated { t.Fatalf("expected pro tunnel, got %d", status) }
	if proTunnel.Plan != "pro" || proTunnel.TTLSeconds != 24*60*60 || proTunnel.RateLimitRPM != 300 || proTunnel.MaxConcurrent != 20 || proTunnel.MaxRequestBytes != 2*1024*1024 || !proTunnel.AutoReconnect {
		t.Fatalf("unexpected pro limits: %+v", proTunnel)
	}

	srv.mu.Lock()
	srv.tunnels[proTunnel.TokenID].State = "killed"
	srv.accounts["paid-user"].Plan = "team"
	srv.mu.Unlock()
	teamTunnel, status := create()
	if status != http.StatusCreated { t.Fatalf("expected team tunnel, got %d", status) }
	if teamTunnel.Plan != "team" || !teamTunnel.ExpiresAt.IsZero() || teamTunnel.RateLimitRPM != 1000 || teamTunnel.MaxConcurrent != 60 || teamTunnel.MaxRequestBytes != 10*1024*1024 || teamTunnel.IdleTimeoutSec != 0 {
		t.Fatalf("unexpected team limits: %+v", teamTunnel)
	}
}

func TestPlansEndpointListsPaidLimits(t *testing.T) {
	srv := NewServer(DefaultConfig())
	ts := httptest.NewServer(srv); defer ts.Close()
	resp, err := http.Get(ts.URL+"/api/v1/plans")
	if err != nil { t.Fatal(err) }
	defer resp.Body.Close()
	var body struct{ Plans []map[string]any `json:"plans"` }
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if resp.StatusCode != http.StatusOK || len(body.Plans) != 3 { t.Fatalf("unexpected plans response: status=%d plans=%d", resp.StatusCode, len(body.Plans)) }
}

func TestAuthRefreshRotatesRememberedCredential(t *testing.T) {
	cfg := DefaultConfig(); cfg.AllowInsecureLogin = true
	srv := NewServer(cfg); ts := httptest.NewServer(srv); defer ts.Close()
	resp, err := http.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewBufferString(`{"username":"remembered-user"}`))
	if err != nil { t.Fatal(err) }
	var login struct{ Token string `json:"token"` }; _ = json.NewDecoder(resp.Body).Decode(&login); resp.Body.Close()
	if login.Token == "" { t.Fatal("expected initial credential") }
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/refresh", nil)
	req.Header.Set("Authorization", "Bearer "+login.Token)
	refreshed, err := http.DefaultClient.Do(req); if err != nil { t.Fatal(err) }
	defer refreshed.Body.Close()
	var body struct{ Token string `json:"token"` }; _ = json.NewDecoder(refreshed.Body).Decode(&body)
	if refreshed.StatusCode != http.StatusOK || body.Token == "" || body.Token == login.Token { t.Fatalf("expected rotated credential, status=%d", refreshed.StatusCode) }
	oldReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/whoami", nil); oldReq.Header.Set("Authorization", "Bearer "+login.Token)
	oldResp, _ := http.DefaultClient.Do(oldReq); oldResp.Body.Close()
	if oldResp.StatusCode != http.StatusUnauthorized { t.Fatalf("expected old credential revoked, got %d", oldResp.StatusCode) }
}

func TestAutoTLSProvisioningAndSDKForwarding(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AllowInsecureLogin = true
	cfg.TLSCertDir = t.TempDir()
	cfg.TLSDomains = []string{"mcp.noqeri.noethric.xyz", "localhost", "127.0.0.1"}
	srv := NewServer(cfg)

	// Provision automatic TLS cert for 127.0.0.1 & test TLS server
	tlsSrv := httptest.NewUnstartedServer(srv)
	tlsSrv.TLS = srv.TLSManager().TLSConfig()
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	lResp, _ := client.Post(tlsSrv.URL+"/api/v1/auth/login", "application/json", bytes.NewBufferString(`{"username":"sdkuser"}`))
	var l struct{ Token string }
	_ = json.NewDecoder(lResp.Body).Decode(&l)
	lResp.Body.Close()

	tReq, _ := http.NewRequest(http.MethodPost, tlsSrv.URL+"/api/v1/tunnels", bytes.NewBufferString(`{"provider":"noqeri"}`))
	tReq.Header.Set("Authorization", "Bearer "+l.Token)
	tResp, _ := client.Do(tReq)
	var tun Tunnel
	_ = json.NewDecoder(tResp.Body).Decode(&tun)
	tResp.Body.Close()

	// Start SDK worker polling /poll and replying via /reply
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 10; i++ {
			pReq, _ := http.NewRequest(http.MethodGet, tlsSrv.URL+"/api/v1/tunnels/"+tun.TokenID+"/poll", nil)
			pReq.Header.Set("Authorization", "Bearer "+l.Token)
			pResp, err := client.Do(pReq)
			if err != nil {
				continue
			}
			var poll struct {
				HasRequest bool   `json:"has_request"`
				RequestID  string `json:"request_id"`
			}
			_ = json.NewDecoder(pResp.Body).Decode(&poll)
			pResp.Body.Close()
			if poll.HasRequest {
				repBody, _ := json.Marshal(map[string]any{
					"request_id": poll.RequestID,
					"payload":    map[string]any{"jsonrpc": "2.0", "id": 99, "result": map[string]any{"forwarded_to_sdk": true}},
				})
				rReq, _ := http.NewRequest(http.MethodPost, tlsSrv.URL+"/api/v1/tunnels/"+tun.TokenID+"/reply", bytes.NewReader(repBody))
				rReq.Header.Set("Authorization", "Bearer "+l.Token)
				rResp, _ := client.Do(rReq)
				rResp.Body.Close()
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()

	time.Sleep(50 * time.Millisecond)
	mReq, _ := http.NewRequest(http.MethodPost, tlsSrv.URL+"/"+tun.TokenID+"/mcp", bytes.NewBufferString(`{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"noqeri_version"}}`))
	mReq.Header.Set("Authorization", "Bearer "+l.Token)
	mResp, err := client.Do(mReq)
	if err != nil {
		t.Fatal(err)
	}
	var out struct {
		Result map[string]any `json:"result"`
	}
	_ = json.NewDecoder(mResp.Body).Decode(&out)
	mResp.Body.Close()
	<-done
	if out.Result["forwarded_to_sdk"] != true {
		t.Fatalf("expected SDK-forwarded response over AutoTLS, got %+v", out)
	}
}
