// Command rp is a tiny OIDC web app (a relying party) for the oidc-provider and
// oidc-postgres-store demos (demo/README.md).
//
//	rp [-listen 127.0.0.1:9000] [-url http://localhost:9000] [-issuer http://localhost:8080/oidc]
//	   [-client demo-web] [-secret demo-web-client-secret]
//	   [-token-endpoint URL] [-replay URL,URL...]
//
// It signs in with the authorization code flow and PKCE, verifies the ID token with go-oidc,
// calls userinfo, and shows what it got. -token-endpoint redeems the code somewhere other than
// discovery says (another hankoid instance), and -replay redeems the same code again at each
// URL afterwards and shows the answers, which should all be invalid_grant.
//
// Pages are HTML for a browser, and JSON for a request with Accept: application/json, which is
// what the scripted demo reads.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

type pending struct {
	nonce, verifier string
}

type result struct {
	IDTokenClaims map[string]any `json:"id_token_claims"`
	UserInfo      map[string]any `json:"userinfo"`
	TokenEndpoint string         `json:"token_endpoint"`
	Replays       []replay       `json:"replays,omitempty"`
	Logout        string         `json:"logout"`
	idToken       string
}

type replay struct {
	TokenEndpoint string `json:"token_endpoint"`
	Status        int    `json:"status"`
	Error         string `json:"error"`
}

func main() {
	listen := flag.String("listen", "127.0.0.1:9000", "address to listen on")
	self := flag.String("url", "http://localhost:9000", "this app's URL, as the browser sees it")
	issuer := flag.String("issuer", "http://localhost:8080/oidc", "the OIDC issuer")
	clientID := flag.String("client", "demo-web", "client ID")
	secret := flag.String("secret", "demo-web-client-secret", "client secret")
	tokenURL := flag.String("token-endpoint", "", "redeem codes here instead of the discovered token endpoint")
	replays := flag.String("replay", "", "comma-separated token endpoints to redeem each code at again")
	flag.Parse()
	log.SetPrefix("rp: ")

	var provider *oidc.Provider
	for i := 0; ; i++ {
		p, err := oidc.NewProvider(context.Background(), *issuer)
		if err == nil {
			provider = p
			break
		}
		if i == 30 {
			log.Fatalf("discovery: %v", err)
		}
		time.Sleep(time.Second)
	}
	endpoint := provider.Endpoint()
	if *tokenURL != "" {
		endpoint.TokenURL = *tokenURL
	}
	cfg := oauth2.Config{
		ClientID: *clientID, ClientSecret: *secret, Endpoint: endpoint,
		RedirectURL: *self + "/callback", Scopes: []string{oidc.ScopeOpenID, "email", "profile"},
	}
	verifier := provider.Verifier(&oidc.Config{ClientID: *clientID})
	var meta struct {
		EndSession string `json:"end_session_endpoint"`
	}
	provider.Claims(&meta)

	var mu sync.Mutex
	states := map[string]pending{}
	results := map[string]*result{}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		page(w, r, http.StatusOK, "Demo web app", nil, `<p><a href="/login">Sign in with hankoid</a></p>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		state, p := random(), pending{nonce: random(), verifier: oauth2.GenerateVerifier()}
		mu.Lock()
		states[state] = p
		mu.Unlock()
		http.Redirect(w, r, cfg.AuthCodeURL(state, oidc.Nonce(p.nonce), oauth2.S256ChallengeOption(p.verifier)), http.StatusFound)
	})
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		mu.Lock()
		p, ok := states[q.Get("state")]
		delete(states, q.Get("state"))
		mu.Unlock()
		if e := q.Get("error"); e != "" {
			fail(w, r, http.StatusForbidden, "sign-in failed: "+e+" "+q.Get("error_description"))
			return
		}
		if !ok {
			fail(w, r, http.StatusBadRequest, "unknown state; start again at /login")
			return
		}
		ctx := r.Context()
		code := q.Get("code")
		tok, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(p.verifier))
		if err != nil {
			fail(w, r, http.StatusBadGateway, "token exchange: "+err.Error())
			return
		}
		raw, _ := tok.Extra("id_token").(string)
		idt, err := verifier.Verify(ctx, raw)
		if err != nil {
			fail(w, r, http.StatusBadGateway, "ID token: "+err.Error())
			return
		}
		if idt.Nonce != p.nonce {
			fail(w, r, http.StatusBadGateway, "ID token: nonce mismatch")
			return
		}
		res := &result{TokenEndpoint: endpoint.TokenURL, idToken: raw}
		idt.Claims(&res.IDTokenClaims)
		ui, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(tok))
		if err != nil {
			fail(w, r, http.StatusBadGateway, "userinfo: "+err.Error())
			return
		}
		ui.Claims(&res.UserInfo)
		for _, u := range strings.Split(*replays, ",") {
			if u = strings.TrimSpace(u); u != "" {
				res.Replays = append(res.Replays, redeemAgain(u, &cfg, code, p.verifier))
			}
		}
		id := random()
		res.Logout = *self + "/logout?r=" + id
		mu.Lock()
		results[id] = res
		mu.Unlock()
		links := `<p><a href="/logout?r=` + id + `">Sign out</a> · <a href="/login">Sign in again</a></p>`
		page(w, r, http.StatusOK, "Signed in", res, links)
	})
	mux.HandleFunc("GET /logout", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		res := results[r.URL.Query().Get("r")]
		mu.Unlock()
		if res == nil || meta.EndSession == "" {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		v := url.Values{"id_token_hint": {res.idToken}, "post_logout_redirect_uri": {*self + "/"}, "client_id": {*clientID}}
		http.Redirect(w, r, meta.EndSession+"?"+v.Encode(), http.StatusFound)
	})
	log.Printf("demo web app at %s (issuer %s, token endpoint %s)", *self, *issuer, endpoint.TokenURL)
	log.Fatal(http.ListenAndServe(*listen, mux))
}

// redeemAgain posts the same code a second time, the way an attacker who copied it would.
func redeemAgain(tokenURL string, cfg *oauth2.Config, code, verifier string) replay {
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {cfg.RedirectURL}, "code_verifier": {verifier}}
	req, _ := http.NewRequest(http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(cfg.ClientSecret))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return replay{TokenEndpoint: tokenURL, Error: err.Error()}
	}
	defer res.Body.Close()
	var body struct {
		Error string `json:"error"`
	}
	json.NewDecoder(res.Body).Decode(&body)
	if body.Error == "" && res.StatusCode == http.StatusOK {
		body.Error = "(none: the code was accepted twice)"
	}
	return replay{TokenEndpoint: tokenURL, Status: res.StatusCode, Error: body.Error}
}

func random() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func wantsJSON(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "application/json")
}

func fail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	log.Print(msg)
	page(w, r, status, "Sign-in failed", map[string]string{"error": msg}, `<p><a href="/login">Try again</a></p>`)
}

func page(w http.ResponseWriter, r *http.Request, status int, title string, v any, links string) {
	if wantsJSON(r) {
		w.Header().Set("Content-Type", "application/json")
		if v == nil {
			v = map[string]string{"page": title}
		}
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(v)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	pre := ""
	if v != nil {
		b, _ := json.MarshalIndent(v, "", "  ")
		pre = "<pre>" + html.EscapeString(string(b)) + "</pre>"
	}
	w.WriteHeader(status)
	fmt.Fprintf(w, `<!doctype html><meta charset="utf-8"><title>%s</title>
<body style="font:14px system-ui;max-width:760px;margin:40px auto;padding:0 16px"><h1>%s</h1>%s%s</body>`,
		html.EscapeString(title), html.EscapeString(title), links, pre)
}
