package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"shopping-list/db"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gofiber/fiber/v2"
	"golang.org/x/oauth2"
)

// Keep bearer credentials out of SQLite and browser storage. A restart
// requires fresh authentication. TokenSource serializes rotated refreshes.
type providerSession struct {
	subject string
	source  oauth2.TokenSource
	expires int64
}

func (a *oidcLogin) remember(sid, subject string, token *oauth2.Token, expires int64) {
	now := time.Now().Unix()
	a.sessions.Range(func(k, v any) bool {
		if v.(*providerSession).expires <= now {
			a.sessions.CompareAndDelete(k, v)
		}
		return true
	})
	ctx := oidc.ClientContext(context.Background(), a.client)
	var source oauth2.TokenSource = oauth2.StaticTokenSource(token)
	if token.RefreshToken != "" {
		source = a.config.TokenSource(ctx, token)
	}
	a.sessions.Store(sid, &providerSession{subject, source, expires})
}

func (a *oidcLogin) forget(sid string) {
	a.sessions.Delete(sid)
	db.DeleteSession(sid)
	closeWebSockets(func(client *webSocketClient) bool { return client.sessionID == sid })
}

// Recheck UserInfo on each protected operation. qts-oidc verifies the
// underlying NAS binding here. Never use a cached positive decision.
func (a *oidcLogin) check(ctx context.Context, sid, subject string) int {
	value, ok := a.sessions.Load(sid)
	if !ok {
		return http.StatusUnauthorized
	}
	session := value.(*providerSession)
	if session.subject != subject || session.expires <= time.Now().Unix() {
		return http.StatusUnauthorized
	}
	token, err := session.source.Token()
	if err != nil {
		var failure *oauth2.RetrieveError
		if errors.As(err, &failure) && failure.ErrorCode == "invalid_grant" {
			return http.StatusUnauthorized
		}
		return http.StatusServiceUnavailable
	}
	if !token.Expiry.IsZero() && !token.Expiry.After(time.Now()) {
		return http.StatusUnauthorized
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.provider.UserInfoEndpoint(), nil)
	if err != nil {
		return http.StatusServiceUnavailable
	}
	token.SetAuthHeader(req)
	req.Header.Set("Accept", "application/json")
	client := *a.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return http.StatusServiceUnavailable
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case 401, 403:
		return http.StatusUnauthorized
	case 200:
	default:
		return http.StatusServiceUnavailable
	}
	var info struct {
		Subject string `json:"sub"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info) != nil {
		return http.StatusServiceUnavailable
	}
	if info.Subject != subject || subject == "" {
		return http.StatusUnauthorized
	}
	if current, _ := a.sessions.Load(sid); current != session || session.expires <= time.Now().Unix() {
		return http.StatusUnauthorized
	}
	return http.StatusOK
}

func oidcLoginRequired(c *fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	if c.Get("X-Koffan-User") != "" || strings.HasPrefix(c.Path(), "/api/") || c.Path() == "/ws" || c.Method() != fiber.MethodGet || c.Get("HX-Request") == "true" {
		c.Set("HX-Redirect", "/login")
		c.Set("X-Koffan-Login", "required")
		return c.Status(401).JSON(fiber.Map{"error": "login_required"})
	}
	return c.Redirect("/login")
}
