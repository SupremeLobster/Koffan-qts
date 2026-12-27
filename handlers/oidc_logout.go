package handlers

import (
	"context"
	"encoding/json"
	"mime"
	"net/url"
	"shopping-list/db"
	"time"

	"github.com/gofiber/fiber/v2"
)

const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// The provider posts directly, without a browser session. Only the signed
// Logout Token identifies the sessions to revoke.
func oidcBackchannelLogout(c *fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	bad := func() error { return c.Status(400).JSON(fiber.Map{"error": "invalid_request"}) }
	media, _, err := mime.ParseMediaType(c.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || len(c.Body()) > 65536 {
		return bad()
	}
	form, err := url.ParseQuery(string(c.Body()))
	if err != nil || len(form["logout_token"]) != 1 {
		return bad()
	}
	ctx, cancel := context.WithTimeout(c.UserContext(), 12*time.Second)
	defer cancel()
	// Logout tokens use the client's ID token signing configuration. This
	// verifies the signature, issuer, audience and expiration before use.
	token, err := sso.verifier.Verify(ctx, form.Get("logout_token"))
	if err != nil {
		return bad()
	}
	var claims struct {
		ID      string                                `json:"jti"`
		SID     json.RawMessage                       `json:"sid"`
		Subject json.RawMessage                       `json:"sub"`
		Nonce   json.RawMessage                       `json:"nonce"`
		Events  map[string]map[string]json.RawMessage `json:"events"`
	}
	now := time.Now()
	var sid string
	if token.Claims(&claims) != nil || claims.ID == "" || claims.Nonce != nil ||
		claims.Events[logoutEvent] == nil || (claims.SID == nil && claims.Subject == nil) ||
		(claims.SID != nil && (json.Unmarshal(claims.SID, &sid) != nil || sid == "")) ||
		(claims.Subject != nil && token.Subject == "") ||
		token.IssuedAt.Before(now.Add(-5*time.Minute)) || token.IssuedAt.After(now.Add(time.Minute)) ||
		!token.Expiry.After(now) || !token.Expiry.After(token.IssuedAt) {
		return bad()
	}
	ids, err := db.LogoutOIDCSessions(sso.prefix, sso.issuer, token.Subject, sid, claims.ID, now.Unix(), token.Expiry.Unix())
	if err != nil {
		return c.SendStatus(503)
	}
	if len(ids) > 0 {
		closeWebSockets(func(client *webSocketClient) bool { return ids[client.sessionID] })
	}
	return c.SendStatus(200)
}
