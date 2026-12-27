package handlers

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/url"
	"shopping-list/db"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/websocket/v2"
	"golang.org/x/oauth2"
)

func TestOIDCFlow(t *testing.T) {
	initTestDatabase(t)
	t.Setenv("MULTI_USER", "false")
	t.Setenv("DISABLE_AUTH", "false")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	var server *httptest.Server
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		out := json.NewEncoder(w)
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			out.Encode(map[string]string{"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token", "jwks_uri": server.URL + "/keys", "userinfo_endpoint": server.URL + "/userinfo"})
		case "/userinfo":
			sub := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				t.Error("missing access token")
			}
			if sub == "denied" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if sub == "other" {
				out.Encode(fiber.Map{"sub": sub, "preferred_username": "nas-one"})
				return
			}
			if sub == "no-profile" {
				out.Encode(fiber.Map{"sub": sub})
				return
			}
			if sub == "mismatch" {
				sub = "one"
			}
			out.Encode(fiber.Map{"sub": sub, "preferred_username": "nas-" + sub, "name": "NAS User " + sub})
		case "/keys":
			out.Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey}}})
		case "/token":
			q, _ := url.ParseQuery(r.FormValue("code"))
			hash := sha256.Sum256([]byte(r.FormValue("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(hash[:]) != q.Get("code_challenge") {
				t.Error("wrong verifier")
			}
			claims, _ := json.Marshal(fiber.Map{"iss": server.URL, "aud": "client", "sub": q.Get("sub"), "sid": q.Get("username"), "nonce": q.Get("nonce"), "preferred_username": q.Get("username"), "name": "Stale Name", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix()})
			signed, _ := signer.Sign(claims)
			token, _ := signed.CompactSerialize()
			out.Encode(fiber.Map{"access_token": q.Get("sub"), "token_type": "Bearer", "id_token": token})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	a := &oidcLogin{issuer: server.URL, admin: "one", client: server.Client(), config: oauth2.Config{ClientID: "client", ClientSecret: "secret", RedirectURL: "https://shop.example/auth/oidc/callback", Scopes: []string{"openid"}}}
	if err := a.discover(); err != nil {
		t.Fatal(err)
	}
	old := sso
	sso = a
	t.Cleanup(func() { sso = old })
	app := fiber.New()
	RegisterOIDC(app)
	app.Post("/login", Login)
	app.Post("/logout", Logout)
	app.Use(AuthMiddleware)
	app.Get("/", func(c *fiber.Ctx) error { return c.SendString(strconv.FormatBool(CurrentUser(c).IsAdmin)) })
	app.Get("/workspaces", func(c *fiber.Ctx) error { return c.SendString(CurrentUser(c).Username) })
	app.Post("/api/offline/sync", func(c *fiber.Ctx) error { return c.SendStatus(204) })
	login := func(sub, name, bad string) string {
		start := authDo(t, app, "", "GET", "/auth/oidc/login", nil, nil)
		u, err := url.Parse(start.location)
		if err != nil {
			t.Fatal(err)
		}
		q := u.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" {
			t.Fatal("missing PKCE or nonce")
		}
		q.Set("sub", sub)
		q.Set("username", name)
		if bad != "" {
			q.Set(bad, "wrong")
		}
		result := authDo(t, app, "", "GET", "/auth/oidc/callback?state="+q.Get("state")+"&code="+url.QueryEscape(q.Encode()), nil, map[string]string{"Cookie": strings.Split(start.header.Get("Set-Cookie"), ";")[0]})
		for _, cookie := range (&http.Response{Header: result.header}).Cookies() {
			if cookie.Name == SessionCookieName {
				return cookie.Value
			}
		}
		return ""
	}
	if login("one", "alice", "state") != "" || login("one", "alice", "nonce") != "" || db.CountUsers() != 0 {
		t.Fatal("invalid OIDC flow accepted")
	}
	if login("denied", "stale", "") != "" || login("mismatch", "stale", "") != "" || db.CountUsers() != 0 {
		t.Fatal("mismatched UserInfo subject accepted")
	}
	fallback := db.OIDCFallbackUsername("legacy")
	legacy, err := db.EnsureOIDCUser(server.URL, "legacy", fallback, fallback, "", false)
	if err != nil {
		t.Fatal(err)
	}
	workspace, err := db.ResolveSessionWorkspace(legacy.ID, 0)
	if err != nil {
		t.Fatal(err)
	}
	oldSession := strings.Replace(a.prefix, "oidc-bc-", "oidc-local-", 1) + generateSessionID()
	if err := db.CreateUserSession(oldSession, time.Now().Add(time.Hour).Unix(), legacy.ID, workspace); err != nil {
		t.Fatal(err)
	}
	if authDo(t, app, oldSession, "GET", "/", nil, nil).location != "/login" {
		t.Fatal("unverified old session accepted")
	}
	upgraded, err := db.GetSession(login("legacy", "", ""))

	if err != nil || upgraded.UserID != legacy.ID || upgraded.WorkspaceID != workspace {
		t.Fatal("lost existing account", err)
	}
	repaired, err := db.GetUserByID(legacy.ID)
	if err != nil || repaired.Username != "nas-legacy" || repaired.DisplayName != "NAS User legacy" {
		t.Fatal("missing userinfo profile", err)
	}
	ws, err := db.GetWorkspace(workspace)
	if err != nil || ws.Name != "nas-legacy" {
		t.Fatal("workspace still uses generated name")
	}
	missing := login("no-profile", "", "")
	if authDo(t, app, missing, "GET", "/workspaces", nil, map[string]string{"Sec-Fetch-Mode": "navigate"}).body != db.OIDCFallbackUsername("no-profile") {
		t.Fatal("missing profile caused redirect loop")
	}
	alice := login("one", "alice", "")
	bob := login("two", "bob", "")
	first, e := db.GetSession(alice)
	if e != nil {
		t.Fatal(e)
	}
	second, e := db.GetSession(bob)
	if e != nil {
		t.Fatal(e)
	}
	if !MultiUser() || first.UserID == second.UserID || first.WorkspaceID == second.WorkspaceID || db.MemberRole(first.WorkspaceID, second.UserID) != "" {
		t.Fatal("workspace isolation failed")
	}
	primary, err := db.GetUserByID(first.UserID)
	if err != nil || primary.Username != "nas-one" || primary.DisplayName != "NAS User one" {
		t.Fatal("UserInfo must override complete ID token profile", err)
	}
	admin := authDo(t, app, alice, "GET", "/", nil, nil)
	member, _ := db.GetUserByID(second.UserID)
	if admin.body != "true" || authDo(t, app, bob, "GET", "/", nil, nil).body != "false" || login("other", "alice", "") != "" {
		t.Fatal("incorrect administrator or unsafe account linking")
	}
	again, e := db.GetSession(login("one", "renamed", ""))
	if e != nil || again.UserID != first.UserID {
		t.Fatal("identity changed on rename")
	}
	if authDo(t, app, alice, "GET", "/", nil, nil).status != 200 {
		t.Fatal("session rejected")
	}
	if authDo(t, app, sessionFor(t, member, second.WorkspaceID), "GET", "/", nil, nil).status == 200 {
		t.Fatal("password session accepted")
	}
	t.Run("backchannel", func(t *testing.T) {
		first := login("three", "phone", "")
		other := login("three", "desktop", "")
		if first == "" || other == "" {
			t.Fatal("login failed")
		}
		post := func(raw string) int {
			return authDo(t, app, "", "POST", "/auth/oidc/backchannel-logout", url.Values{"logout_token": {raw}}, nil).status
		}
		sign := func(fields fiber.Map) string {
			now := time.Now().Unix()
			claims := fiber.Map{"iss": server.URL, "aud": "client", "iat": now, "exp": now + 120, "jti": generateSessionID(), "events": fiber.Map{logoutEvent: fiber.Map{}}}
			for k, v := range fields {
				claims[k] = v
			}
			payload, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			signed, err := signer.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := signed.CompactSerialize()
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		for _, invalid := range []fiber.Map{
			{}, {"sub": "three", "sid": nil}, {"sub": "three", "sid": ""}, {"sub": "three", "nonce": ""}, {"sub": "three", "aud": "elsewhere"}, {"sub": "three", "iss": "https://other.invalid"},
			{"sub": "three", "exp": 1}, {"sub": "three", "iat": 1}, {"sub": "three", "jti": ""}, {"sub": "three", "events": fiber.Map{}},
		} {
			if post(sign(invalid)) != 400 {
				t.Fatalf("accepted invalid token: %v", invalid)
			}
		}
		if post(sign(fiber.Map{"sub": "three"})+"broken") != 400 {
			t.Fatal("bad signature accepted")
		}
		if post(sign(fiber.Map{"sub": "two", "sid": "phone"})) != 200 {
			t.Fatal("unknown session should succeed")
		}
		if _, err := db.GetSession(first); err != nil {
			t.Fatal("mismatched logout ended a session")
		}
		socket := newWebSocketClient(&recordingWebSocketWriter{})
		socket.sessionID = first
		conn := new(websocket.Conn)
		clientsMu.Lock()
		clients[conn] = socket
		clientsMu.Unlock()
		defer func() { clientsMu.Lock(); delete(clients, conn); clientsMu.Unlock(); socket.close() }()
		if post(sign(fiber.Map{"sid": "phone"})) != 200 {
			t.Fatal("sid logout failed")
		}
		waitForWebSocketSignal(t, socket.stopped, "socket remained open")
		if _, err := db.GetSession(first); err == nil {
			t.Fatal("revoked session still active")
		}
		if _, err := db.GetSession(other); err != nil {
			t.Fatal("unrelated device logged out")
		}
		raw := sign(fiber.Map{"sub": "three"})
		if post(raw) != 200 {
			t.Fatal("subject logout failed")
		}
		if _, err := db.GetSession(other); err == nil {
			t.Fatal("subject logout missed session")
		}
		fresh := login("three", "new", "")
		if post(raw) != 200 {
			t.Fatal("retry failed")
		}
		if _, err := db.GetSession(fresh); err != nil {
			t.Fatal("retry revoked new session")
		}
	})
	// Recreate the OIDC configuration as on restart, then take the provider offline.
	restarted := &oidcLogin{issuer: a.issuer, admin: a.admin, client: server.Client(), config: a.config}
	if err := restarted.discover(); err != nil {
		t.Fatal(err)
	}
	sso = restarted
	before := requests.Load()
	if authDo(t, app, alice, "GET", "/workspaces", nil, nil).body != "nas-one" || requests.Load() != before {
		t.Fatal("reading an existing session should not contact the provider")
	}
	server.Close()
	if authDo(t, app, bob, "POST", "/api/offline/sync", nil, nil).status != 204 {
		t.Fatal("provider outage blocked a valid local session")
	}
	if !socketStillAllowed(&webSocketClient{sessionID: bob, userID: second.UserID, workspaceID: second.WorkspaceID}) {
		t.Fatal("valid session lost WebSocket access")
	}
	if _, err := db.DB.Exec("UPDATE sessions SET expires_at = ? WHERE id = ?", time.Now().Unix()-1, bob); err != nil {
		t.Fatal(err)
	}
	if authDo(t, app, bob, "POST", "/api/offline/sync", nil, nil).status != 401 {
		t.Fatal("expired local session allowed sync")
	}
	if authDo(t, app, bob, "GET", "/workspaces", nil, nil).location != "/login" {
		t.Fatal("expired local session allowed read")
	}
	authDo(t, app, again.ID, "POST", "/logout", nil, nil)
	if _, err := db.GetSession(again.ID); err == nil {
		t.Fatal("logout failed")
	}
}

func TestOIDCExplicitQTSLink(t *testing.T) {
	initTestDatabase(t)
	original, err := db.EnsureQNAPUser("alice", false)
	if err != nil {
		t.Fatal(err)
	}
	linked, err := db.EnsureOIDCUser("issuer", "123", "different", "Different", "alice", false)
	if err != nil || linked.ID != original.ID {
		t.Fatal("explicit link failed", err)
	}
	if _, err = db.EnsureOIDCUser("other", "123", "different", "Different", "alice", false); err == nil {
		t.Fatal("identity reassigned")
	}
}

func TestOIDCLoginPage(t *testing.T) {
	tmpl, err := template.New("login").Funcs(template.FuncMap{"asset": func(s string) string { return s }, "toJSON": func(any) string { return "" }}).ParseFiles("../templates/login.html")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err = tmpl.ExecuteTemplate(&out, "login", fiber.Map{"OIDC": true, "MultiUser": true, "Error": "link"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `action="/auth/oidc/login"`) || !strings.Contains(out.String(), "oidc.link_error") || strings.Contains(out.String(), `name="password"`) {
		t.Fatal("incorrect login controls")
	}
}

func TestProfileNames(t *testing.T) {
	info := oidcProfile{Preferred: "preferred", Username: "username", Email: "email@example.org", Name: "Full Name"}
	for _, want := range []string{"preferred", "username", "email@example.org", db.OIDCFallbackUsername("sub")} {
		got, display := profileNames("sub", info)
		if got != want || display != "Full Name" {
			t.Fatalf("got %s (%s), want %s", got, display, want)
		}
		switch want {
		case "preferred":
			info.Preferred = ""
		case "username":
			info.Username = ""
		case "email@example.org":
			info.Email = ""
		}
	}
}
