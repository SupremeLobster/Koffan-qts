package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"shopping-list/db"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/gofiber/fiber/v2"
	"golang.org/x/oauth2"
)

type oidcLogin struct {
	config                oauth2.Config
	verifier              *oidc.IDTokenVerifier
	provider              *oidc.Provider
	issuer, admin, prefix string
	links                 map[string]string
	client                *http.Client
}

var sso *oidcLogin

func OIDCEnabled() bool  { return sso != nil }
func externalAuth() bool { return OIDCEnabled() || QNAPAuthEnabled() }

func InitOIDC() error {
	mode := os.Getenv("OIDC_AUTH")
	if mode == "" || mode == "false" {
		return nil
	}
	if mode != "true" || QNAPAuthEnabled() || isAuthDisabled() {
		return errors.New("OIDC_AUTH must be true or false and cannot be enabled alongside QNAP_AUTH or DISABLE_AUTH")
	}
	a := &oidcLogin{issuer: os.Getenv("OIDC_ISSUER"), admin: os.Getenv("OIDC_ADMIN_SUB"), client: &http.Client{Timeout: 12 * time.Second}}
	origin, err := qnapOrigin(os.Getenv("OIDC_BASE_URL"))
	if err != nil || origin.Scheme != "https" {
		return errors.New("OIDC_BASE_URL must be Koffan's public HTTPS origin")
	}
	a.config = oauth2.Config{ClientID: os.Getenv("OIDC_CLIENT_ID"), ClientSecret: os.Getenv("OIDC_CLIENT_SECRET"), RedirectURL: origin.String() + "/auth/oidc/callback", Scopes: []string{oidc.ScopeOpenID, "profile"}}
	if os.Getenv("OIDC_REQUEST_EMAIL") == "true" {
		a.config.Scopes = append(a.config.Scopes, "email")
	}
	if a.config.ClientID == "" || a.config.ClientSecret == "" {
		return errors.New("missing OIDC_CLIENT_ID or OIDC_CLIENT_SECRET")
	}
	if raw := os.Getenv("OIDC_ACCOUNT_LINKS"); raw != "" {
		if json.Unmarshal([]byte(raw), &a.links) != nil {
			return errors.New("OIDC_ACCOUNT_LINKS must map subjects to existing usernames in JSON")
		}
		for sub, name := range a.links {
			if sub == "" || !ValidUsername(name) {
				return errors.New("invalid OIDC account link")
			}
		}
	}
	if err := a.discover(); err != nil {
		return err
	}
	sso = a
	return nil
}

func (a *oidcLogin) discover() error {
	issuer, err := url.Parse(a.issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
		return errors.New("OIDC_ISSUER must be an HTTPS issuer URL")
	}
	ctx := oidc.ClientContext(context.Background(), a.client)
	provider, err := oidc.NewProvider(ctx, a.issuer)
	if err != nil {
		return fmt.Errorf("OIDC discovery: %w", err)
	}
	a.config.Endpoint = provider.Endpoint()
	var metadata struct {
		Keys     string `json:"jwks_uri"`
		UserInfo string `json:"userinfo_endpoint"`
	}
	if err = provider.Claims(&metadata); err != nil {
		return err
	}
	for _, endpoint := range []string{a.config.Endpoint.AuthURL, a.config.Endpoint.TokenURL, metadata.Keys} {
		u, e := url.Parse(endpoint)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return errors.New("OIDC requires HTTPS authorization, token and key endpoints")
		}
	}
	if metadata.UserInfo == "" {
		// Some providers serve UserInfo without listing it in discovery.
		cfg := oidc.ProviderConfig{UserInfoURL: strings.TrimRight(a.issuer, "/") + "/userinfo", IssuerURL: a.issuer, JWKSURL: metadata.Keys}
		a.provider = cfg.NewProvider(ctx)
	} else {
		endpoint, e := url.Parse(metadata.UserInfo)
		if e != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil {
			return errors.New("OIDC requires HTTPS UserInfo")
		}
		a.provider = provider
	}
	a.verifier = provider.VerifierContext(ctx, &oidc.Config{ClientID: a.config.ClientID})
	a.prefix = fmt.Sprintf("oidc-%x-", sha256.Sum256([]byte(a.issuer+"\x00"+a.config.ClientID+"\x00"+a.admin)))
	return nil
}

func sessionMatchesMode(id string) bool {
	if sso != nil {
		return strings.HasPrefix(id, sso.prefix)
	}
	return !strings.HasPrefix(id, "oidc-")
}

const flowCookie = "__Host-koffan-oidc"

// Mark sessions that already tried UserInfo so missing claims cannot cause a loop.
const profileSession = "userinfo-"

func oidcStart(c *fiber.Ctx) error { return beginOIDC(c, "") }

func beginOIDC(c *fiber.Ctx, refreshSession string) error {
	c.Set("Cache-Control", "no-store")
	verifier := oauth2.GenerateVerifier()
	state, nonce := generateSessionID(), generateSessionID()
	value := state + "." + nonce + "." + verifier
	if refreshSession != "" {
		value += fmt.Sprintf(".%x", sha256.Sum256([]byte(refreshSession)))
	}
	c.Cookie(&fiber.Cookie{Name: flowCookie, Value: value, Path: "/", HTTPOnly: true, Secure: true, SameSite: "Lax", MaxAge: 300})
	return c.Redirect(sso.config.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)))
}

func oidcCallback(c *fiber.Ctx) error {
	c.Set("Cache-Control", "no-store")
	c.Set("Referrer-Policy", "no-referrer")
	flow := strings.Split(c.Cookies(flowCookie), ".")
	c.Cookie(&fiber.Cookie{Name: flowCookie, Path: "/", HTTPOnly: true, Secure: true, SameSite: "Lax", MaxAge: -1})
	fail := func() error { return c.Redirect("/login?error=oidc") }
	old := c.Cookies(SessionCookieName)
	refresh := len(flow) == 4
	if refresh && (old == "" || flow[3] != fmt.Sprintf("%x", sha256.Sum256([]byte(old)))) {
		return fail()
	}
	if (!refresh && len(flow) != 3) || flow[0] == "" || flow[0] != c.Query("state") || flow[1] == "" || flow[2] == "" || c.Query("code") == "" || c.Query("error") != "" {
		return fail()
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(c.UserContext(), sso.client), 20*time.Second)
	defer cancel()
	token, err := sso.config.Exchange(ctx, c.Query("code"), oauth2.VerifierOption(flow[2]))
	if err != nil {
		return fail()
	}
	raw, _ := token.Extra("id_token").(string)
	id, err := sso.verifier.Verify(ctx, raw)
	if err != nil || id.Subject == "" || id.Nonce != flow[1] {
		return fail()
	}
	next := "/"
	if refresh {
		prior, e := db.GetSession(old)
		if e != nil || prior.ExpiresAt <= time.Now().Unix() {
			return fail()
		}
		subject, e := db.OIDCSubject(prior.UserID, sso.issuer)
		if e != nil || subject != id.Subject {
			return fail()
		}
		next = "/workspaces"
	}
	var claims struct {
		Authorized string `json:"azp"`
	}
	if id.Claims(&claims) != nil || (claims.Authorized != "" || len(id.Audience) > 1) && claims.Authorized != sso.config.ClientID {
		return fail()
	}
	var info oidcProfile
	profile, err := sso.provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err != nil {
		log.Print("[OIDC] UserInfo request failed. Check endpoint access and client permissions.")
		return fail()
	}
	if profile.Subject != id.Subject || profile.Claims(&info) != nil {
		log.Print("[OIDC] Rejected UserInfo response with mismatched subject or invalid claims.")
		return fail()
	}
	username, display := profileNames(id.Subject, info)
	user, err := db.EnsureOIDCUser(sso.issuer, id.Subject, username, display, sso.links[id.Subject], id.Subject == sso.admin)
	if err != nil {
		return c.Redirect("/login?error=link")
	}
	if user.Username == db.OIDCFallbackUsername(id.Subject) {
		if username != user.Username {
			log.Print("[OIDC] Generated username retained: requested username unavailable or account explicitly linked")
		} else {
			log.Print("[OIDC] UserInfo returned no usable username. Check the client profile scope and preferred_username claim.")
		}
	}
	preferred := int64(0)
	if prior, e := db.GetSession(old); e == nil && prior.UserID == user.ID {
		preferred = prior.WorkspaceID
	}
	workspace, err := db.ResolveSessionWorkspace(user.ID, preferred)
	if err != nil {
		return fail()
	}
	sid := sso.prefix + profileSession + generateSessionID()
	expires := time.Now().Add(getSessionDuration())
	if db.CreateUserSession(sid, expires.Unix(), user.ID, workspace) != nil {
		return fail()
	}
	if old != "" {
		db.DeleteSession(old)
		closeWebSockets(func(client *webSocketClient) bool { return client.sessionID == old })
	}
	c.Cookie(&fiber.Cookie{Name: SessionCookieName, Value: sid, Path: "/", HTTPOnly: true, Secure: true, SameSite: "Lax", Expires: expires})
	return switchingPage(c, next, strconv.FormatInt(user.ID, 10)+":"+strconv.FormatInt(workspace, 10))
}

func RegisterOIDC(app *fiber.App) {
	if OIDCEnabled() {
		app.Get("/auth/oidc/login", oidcStart)
		app.Get("/auth/oidc/callback", oidcCallback)
	}
}

type oidcProfile struct {
	Preferred string `json:"preferred_username"`
	Username  string `json:"username"`
	Email     string `json:"email"`
	Name      string `json:"name"`
}

func usableUsername(name string) bool { return ValidUsername(name) && len(name) <= MaxUsernameLength }

func profileNames(subject string, info oidcProfile) (string, string) {
	username := db.OIDCFallbackUsername(subject)
	for _, candidate := range []string{info.Preferred, info.Username, info.Email} {
		if usableUsername(candidate) {
			username = candidate
			break
		}
	}
	if display := cleanDisplayName(info.Name); display != "" && len(display) <= MaxDisplayNameLength {
		return username, display
	}
	return username, username
}
