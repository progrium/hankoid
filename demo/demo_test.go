// Package demo holds the scripted versions of the demos in README.md. Each test runs the same
// steps as its walkthrough, against real hankoid binaries started from hankoid.yaml, with the
// browser played by an HTTP client. They double as end-to-end tests.
//
// The tests that need hankoid run when HANKOID_TEST_DATABASE_URL is set, like the store's tests.
// They create a scratch database next to that one (so the role needs CREATEDB) and drop it after.
// TestDesignProcessDemo needs only git.
//
//	HANKOID_TEST_DATABASE_URL=postgres://… go test -v ./demo
package demo

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// env is one running hankoid (serve all) on a scratch database, shared by the tests.
type env struct {
	dir                          string // binaries, config, signing key, logs
	hankoid, rp, ninep           string // binaries
	config                       string
	dbURL                        string
	public, admin, front, front2 string // ports
	rpPort, ninepPort            string
	base                         string // http://localhost:<front>
	userID                       string
}

var (
	envOnce  sync.Once
	theEnv   *env
	envErr   error
	cleanups []func()
)

func TestMain(m *testing.M) {
	code := m.Run()
	for i := len(cleanups) - 1; i >= 0; i-- {
		cleanups[i]()
	}
	os.Exit(code)
}

// hankoidEnv starts hankoid once, or skips the test without a database.
func hankoidEnv(t *testing.T) *env {
	t.Helper()
	if testing.Short() {
		t.Skip("skipping the demos in -short mode")
	}
	base := os.Getenv("HANKOID_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("HANKOID_TEST_DATABASE_URL not set")
	}
	envOnce.Do(func() { theEnv, envErr = startEnv(base) })
	if envErr != nil {
		t.Fatal(envErr)
	}
	return theEnv
}

func freePort() string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	return fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
}

func build(dir string) (hankoid, rp, ninep string, err error) {
	hankoid, rp, ninep = filepath.Join(dir, "hankoid"), filepath.Join(dir, "rp"), filepath.Join(dir, "ninep")
	for out, pkg := range map[string]string{hankoid: "./cmd/hankoid", rp: "./demo/rp", ninep: "./demo/ninep"} {
		cmd := exec.Command("go", "build", "-o", out, pkg)
		cmd.Dir = ".."
		if b, err := cmd.CombinedOutput(); err != nil {
			return "", "", "", fmt.Errorf("go build %s: %v\n%s", pkg, err, b)
		}
	}
	return
}

func startEnv(baseURL string) (*env, error) {
	dir, err := os.MkdirTemp("", "hankoid-demo-")
	if err != nil {
		return nil, err
	}
	cleanups = append(cleanups, func() { os.RemoveAll(dir) })
	e := &env{dir: dir, public: freePort(), admin: freePort(), front: freePort(), front2: freePort(),
		rpPort: freePort(), ninepPort: freePort()}
	e.base = "http://localhost:" + e.front
	if e.hankoid, e.rp, e.ninep, err = build(dir); err != nil {
		return nil, err
	}

	// A scratch database beside the test one.
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, baseURL)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	name := fmt.Sprintf("hankoid_demo_%d", os.Getpid())
	conn.Exec(ctx, "DROP DATABASE IF EXISTS "+name)
	if _, err := conn.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		conn.Close(ctx)
		return nil, fmt.Errorf("create database (the role needs CREATEDB): %w", err)
	}
	cleanups = append(cleanups, func() {
		conn.Exec(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		conn.Close(context.Background())
	})
	u, _ := url.Parse(baseURL)
	u.Path = "/" + name
	e.dbURL = u.String()

	// hankoid.yaml, with free ports in place of the walkthrough's.
	raw, err := os.ReadFile("hankoid.yaml")
	if err != nil {
		return nil, err
	}
	cfg := strings.NewReplacer(":8000", ":"+e.public, ":8001", ":"+e.admin, ":8080", ":"+e.front,
		":9000", ":"+e.rpPort, "!5640", "!"+e.ninepPort).Replace(string(raw))
	e.config = filepath.Join(dir, "hankoid.yaml")
	if err := os.WriteFile(e.config, []byte(cfg), 0o600); err != nil {
		return nil, err
	}
	if out, err := e.run(nil, "oidc", "genkey", "-o", filepath.Join(dir, "signing.pem")); err != nil {
		return nil, fmt.Errorf("genkey: %v\n%s", err, out)
	}
	if out, err := e.run(nil, "migrate", "up", "--config", e.config); err != nil {
		return nil, fmt.Errorf("migrate up: %v\n%s", err, out)
	}
	if err := e.start("hankoid", e.hankoid, "serve", "all", "--config", e.config); err != nil {
		return nil, err
	}
	if err := waitHTTP(e.base + "/oidc/.well-known/openid-configuration"); err != nil {
		return nil, fmt.Errorf("hankoid didn't start: %v\n%s", err, e.log("hankoid"))
	}
	if e.userID, err = e.createUser("alice", "alice@example.com"); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *env) environ(extra ...string) []string {
	return append(os.Environ(), append([]string{"DATABASE_URL=" + e.dbURL}, extra...)...)
}

// run runs hankoid and returns its combined output.
func (e *env) run(stdin io.Reader, args ...string) (string, error) {
	cmd := exec.Command(e.hankoid, args...)
	cmd.Env = e.environ()
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// start runs a long-lived process, logging to dir/name.log, until the tests end.
func (e *env) start(name, bin string, args ...string) error {
	_, err := e.startCmd(name, bin, args...)
	return err
}

func (e *env) startCmd(name, bin string, args ...string) (*exec.Cmd, error) {
	f, err := os.Create(filepath.Join(e.dir, name+".log"))
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = e.environ()
	cmd.Stdout, cmd.Stderr = f, f
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); f.Close(); close(done) }()
	stop := func() {
		cmd.Process.Kill()
		<-done
	}
	cleanups = append(cleanups, stop)
	return cmd, nil
}

func (e *env) log(name string) string {
	b, _ := os.ReadFile(filepath.Join(e.dir, name+".log"))
	return string(b)
}

func waitHTTP(u string) error {
	var err error
	for range 100 {
		var res *http.Response
		if res, err = http.Get(u); err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("%s: %s", u, res.Status)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

func waitTCP(addr string) error {
	var err error
	for range 100 {
		var c net.Conn
		if c, err = net.Dial("tcp", addr); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return err
}

// adminAPI calls Hanko's admin API, which the walkthrough reaches through /admin instead.
func (e *env) adminAPI(method, path string, body any, out any) error {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, "http://127.0.0.1:"+e.admin+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	rb, _ := io.ReadAll(res.Body)
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("admin API %s %s: %s %s", method, path, res.Status, rb)
	}
	if out != nil {
		return json.Unmarshal(rb, out)
	}
	return nil
}

// createUser stands in for registering at /signin with a passcode from Mailpit.
func (e *env) createUser(username, email string) (string, error) {
	var u struct {
		ID string `json:"id"`
	}
	err := e.adminAPI("POST", "/users", map[string]any{"username": username,
		"emails": []map[string]any{{"address": email, "is_primary": true, "is_verified": true}}}, &u)
	return u.ID, err
}

// browser is a signed-in browser: a cookie jar holding a fresh Hanko session for alice. It stands
// in for signing in at /signin with a passkey or passcode.
func (e *env) browser(t *testing.T) *http.Client {
	t.Helper()
	var s struct {
		Token string `json:"session_token"`
	}
	if err := e.adminAPI("POST", "/sessions", map[string]string{"user_id": e.userID}, &s); err != nil {
		t.Fatal(err)
	}
	b := anonymousBrowser()
	u, _ := url.Parse(e.base)
	b.Jar.SetCookies(u, []*http.Cookie{{Name: "hanko", Value: s.Token, Path: "/"}})
	return b
}

func anonymousBrowser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, Timeout: 20 * time.Second}
}

func getJSON(t *testing.T, c *http.Client, u string, out any) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", u, nil)
	req.Header.Set("Accept", "application/json")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			t.Fatalf("GET %s: %s: %s", u, res.Status, b)
		}
	}
	return res
}

// --- oidc-provider

type rpResult struct {
	IDTokenClaims map[string]any `json:"id_token_claims"`
	UserInfo      map[string]any `json:"userinfo"`
	TokenEndpoint string         `json:"token_endpoint"`
	Logout        string         `json:"logout"`
	Replays       []struct {
		TokenEndpoint string `json:"token_endpoint"`
		Status        int    `json:"status"`
		Error         string `json:"error"`
	} `json:"replays"`
	Error string `json:"error"`
}

func (e *env) startRP(t *testing.T, name string, args ...string) string {
	t.Helper()
	cmd, err := e.startCmd(name, e.rp, append([]string{"-listen", "127.0.0.1:" + e.rpPort,
		"-url", "http://localhost:" + e.rpPort, "-issuer", e.base + "/oidc"}, args...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	rp := "http://localhost:" + e.rpPort
	if err := waitHTTP(rp + "/"); err != nil {
		t.Fatalf("rp didn't start: %v\n%s", err, e.log(name))
	}
	return rp
}

// TestOIDCProviderDemo is the oidc-provider demo: a web app signs in through hankoid.
func TestOIDCProviderDemo(t *testing.T) {
	e := hankoidEnv(t)
	rp := e.startRP(t, "rp-provider")

	// Signed out, "Sign in with hankoid" lands on hankoid's sign-in page, naming the app.
	res := getJSON(t, anonymousBrowser(), rp+"/login", nil)
	if res.Request.URL.Path != "/signin" || !strings.Contains(res.Request.URL.Query().Get("to"), "Demo web app") {
		t.Fatalf("signed out: ended at %s, want /signin naming the app", res.Request.URL)
	}

	// Signed in, it comes back to the app with a verified ID token and userinfo.
	b := e.browser(t)
	var r rpResult
	if res := getJSON(t, b, rp+"/login", &r); res.StatusCode != http.StatusOK {
		t.Fatalf("sign-in: %s %s\n%s", res.Status, r.Error, e.log("hankoid"))
	}
	if r.IDTokenClaims["iss"] != e.base+"/oidc" || fmt.Sprint(r.IDTokenClaims["aud"]) != "[demo-web]" ||
		r.IDTokenClaims["sub"] != e.userID || r.IDTokenClaims["email"] != "alice@example.com" {
		t.Errorf("ID token claims: %v", r.IDTokenClaims)
	}
	if r.UserInfo["sub"] != e.userID || r.UserInfo["preferred_username"] != "alice" {
		t.Errorf("userinfo: %v", r.UserInfo)
	}
	t.Logf("signed in: sub=%v email=%v preferred_username=%v", r.IDTokenClaims["sub"], r.IDTokenClaims["email"], r.UserInfo["preferred_username"])

	// Sign out goes through hankoid's end-session endpoint and back to the app, and ends the
	// Hanko session.
	res = getJSON(t, b, r.Logout, nil)
	if res.Request.URL.String() != rp+"/" {
		t.Errorf("sign-out ended at %s, want %s/", res.Request.URL, rp)
	}
	if res := getJSON(t, b, e.base+"/account/api/devices", nil); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("after sign-out, the Hanko session still works: %s", res.Status)
	}
}

// --- oidc-postgres-store

// TestOIDCPostgresStoreDemo is the oidc-postgres-store demo: two instances share codes.
func TestOIDCPostgresStoreDemo(t *testing.T) {
	e := hankoidEnv(t)

	// A second frontend on the same config and database.
	front2 := "http://127.0.0.1:" + e.front2
	cmd, err := e.startCmd("frontend2", e.hankoid, "serve", "frontend", "--config", e.config, "--frontend-listen", "127.0.0.1:"+e.front2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	if err := waitHTTP(front2 + "/oidc/jwks.json"); err != nil {
		t.Fatalf("second frontend: %v\n%s", err, e.log("frontend2"))
	}

	// The app is sent to instance A to sign in, redeems the code at instance B, and then tries
	// the same code again at both.
	rp := e.startRP(t, "rp-store", "-token-endpoint", front2+"/oidc/token",
		"-replay", e.base+"/oidc/token,"+front2+"/oidc/token")
	var r rpResult
	if res := getJSON(t, e.browser(t), rp+"/login", &r); res.StatusCode != http.StatusOK {
		t.Fatalf("sign-in: %s %s\n%s", res.Status, r.Error, e.log("frontend2"))
	}
	if r.TokenEndpoint != front2+"/oidc/token" || r.IDTokenClaims["sub"] != e.userID {
		t.Errorf("redeemed at %s for %v", r.TokenEndpoint, r.IDTokenClaims["sub"])
	}
	if len(r.Replays) != 2 {
		t.Fatalf("replays: %+v", r.Replays)
	}
	for _, rr := range r.Replays {
		if rr.Status != http.StatusBadRequest || rr.Error != "invalid_grant" {
			t.Errorf("replay at %s: %d %s, want 400 invalid_grant", rr.TokenEndpoint, rr.Status, rr.Error)
		}
	}

	// The code is a row in hankoid.oidc_auth_codes, marked used.
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, e.dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var codes, used int
	if err := conn.QueryRow(ctx, "SELECT count(*), count(used_at) FROM hankoid.oidc_auth_codes").Scan(&codes, &used); err != nil {
		t.Fatal(err)
	}
	if used == 0 {
		t.Errorf("hankoid.oidc_auth_codes: %d codes, %d used", codes, used)
	}
	t.Logf("hankoid.oidc_auth_codes: %d codes, %d used", codes, used)
}

// --- device-sign-in

var userCodeRE = regexp.MustCompile(`code ([B-DF-HJ-NP-TV-Z]{4}-[B-DF-HJ-NP-TV-Z]{4})`)

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (e *env) resource() string { return "ws://localhost:" + e.front + "/9p/files" }

// login runs "hankoid login" and approves its code at /device in the browser, as the user would.
func (e *env) login(t *testing.T, creds, deviceName string) {
	t.Helper()
	cmd := exec.Command(e.hankoid, "login", "--credentials", creds, "--name", deviceName, e.resource())
	cmd.Env = e.environ()
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	code := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			out.WriteString(sc.Text() + "\n")
			if m := userCodeRE.FindStringSubmatch(sc.Text()); m != nil {
				code <- m[1]
			}
		}
	}()
	var userCode string
	select {
	case userCode = <-code:
	case <-time.After(15 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("hankoid login printed no code:\n%s", out.String())
	}

	b := e.browser(t)
	res, err := b.Get(e.base + "/device?user_code=" + userCode)
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	m := csrfRE.FindSubmatch(page)
	if res.StatusCode != http.StatusOK || m == nil || !bytes.Contains(page, []byte(deviceName)) {
		t.Fatalf("confirm page: %s\n%s", res.Status, page)
	}
	form := url.Values{"csrf": {string(m[1])}, "user_code": {userCode}, "action": {"approve"}}
	req, _ := http.NewRequest("POST", e.base+"/device", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.base)
	res, err = b.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	page, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if !bytes.Contains(page, []byte("Device approved")) {
		t.Fatalf("approve: %s\n%s", res.Status, page)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil || !strings.Contains(out.String(), "Signed in to "+e.resource()) {
			t.Fatalf("hankoid login: %v\n%s", err, out.String())
		}
	case <-time.After(20 * time.Second):
		cmd.Process.Kill()
		t.Fatalf("hankoid login didn't finish after approval:\n%s", out.String())
	}
}

func (e *env) credGet(creds, stdin string) (string, error) {
	cmd := exec.Command(e.hankoid, "cred", "get", "--credentials", creds, e.resource())
	cmd.Env = e.environ()
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

type introspection struct {
	Active   bool   `json:"active"`
	Username string `json:"username"`
	DeviceID string `json:"did"`
	ClientID string `json:"client_id"`
}

// introspect is what a resource does with a token: the walkthrough's curl -u files:….
func (e *env) introspect(t *testing.T, token string) introspection {
	t.Helper()
	req, _ := http.NewRequest("POST", e.base+"/oidc/introspect", strings.NewReader(url.Values{"token": {token}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("files", "demo-files-resource-secret")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var in introspection
	if err := json.NewDecoder(res.Body).Decode(&in); err != nil {
		t.Fatalf("introspect: %s: %v", res.Status, err)
	}
	return in
}

type device struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	ClientName string `json:"client_name"`
}

func (e *env) devices(t *testing.T) []device {
	t.Helper()
	var list []device
	if res := getJSON(t, e.browser(t), e.base+"/account/api/devices", &list); res.StatusCode != http.StatusOK {
		t.Fatalf("devices: %s", res.Status)
	}
	return list
}

// removeDevice is the Remove button on /account/devices.
func (e *env) removeDevice(t *testing.T, id string) {
	t.Helper()
	req, _ := http.NewRequest("DELETE", e.base+"/account/api/devices/"+id, nil)
	req.Header.Set("X-Account-UI", "1")
	res, err := e.browser(t).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("remove device: %s", res.Status)
	}
}

func (e *env) findDevice(t *testing.T, name string) device {
	t.Helper()
	for _, d := range e.devices(t) {
		if d.Name == name {
			return d
		}
	}
	t.Fatalf("no device %q in %v", name, e.devices(t))
	return device{}
}

// TestDeviceSignInDemo is the device-sign-in demo: a machine signs in with a code approved in
// the browser, and loses access when the device is removed.
func TestDeviceSignInDemo(t *testing.T) {
	e := hankoidEnv(t)
	creds := filepath.Join(t.TempDir(), "credentials.json")

	e.login(t, creds, "demo-laptop")
	out, err := e.credGet(creds, "")
	token, ok := strings.CutPrefix(out, "Authorization: Bearer ")
	if err != nil || !ok {
		t.Fatalf("cred get: %v %s", err, out)
	}
	in := e.introspect(t, token)
	if !in.Active || in.Username != "alice" || in.ClientID != "demo-cli" || in.DeviceID == "" {
		t.Fatalf("introspection while signed in: %+v", in)
	}
	d := e.findDevice(t, "demo-laptop")
	if d.ID != in.DeviceID || d.ClientName != "Demo files CLI" {
		t.Errorf("device %+v, introspection says %s", d, in.DeviceID)
	}
	t.Logf("signed in as %s on device %s", in.Username, in.DeviceID)

	// Removing the device on /account/devices: introspection refuses the token at once, and the
	// next refresh is refused, so the machine is signed out.
	e.removeDevice(t, d.ID)
	if in := e.introspect(t, token); in.Active {
		t.Errorf("introspection after removal: %+v", in)
	}
	out, err = e.credGet(creds, "HTTP/1.1 401 Unauthorized")
	if err == nil || !strings.Contains(out, "not signed in to "+e.resource()) {
		t.Errorf("cred get after removal: %v %s", err, out)
	}

	// Signing in again and then "hankoid logout" removes the device from the machine's side.
	e.login(t, creds, "demo-laptop-2")
	e.findDevice(t, "demo-laptop-2")
	if out, err := e.run(nil, "logout", "--credentials", creds, e.resource()); err != nil {
		t.Fatalf("logout: %v %s", err, out)
	}
	for _, d := range e.devices(t) {
		if d.Name == "demo-laptop-2" {
			t.Errorf("device still listed after hankoid logout: %+v", d)
		}
	}
}

// --- builtin-gateway

// TestBuiltinGatewayDemo is the builtin-gateway demo: a 9P client reaches a 9P server through
// the gateway as the signed-in user, and is cut off when the device is removed.
func TestBuiltinGatewayDemo(t *testing.T) {
	e := hankoidEnv(t)
	cmd, err := e.startCmd("ninep-serve", e.ninep, "serve", "-addr", "127.0.0.1:"+e.ninepPort)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	if err := waitTCP("127.0.0.1:" + e.ninepPort); err != nil {
		t.Fatal(err)
	}

	// Without a token, the handshake is refused and points at the resource metadata.
	req, _ := http.NewRequest("GET", "http://localhost:"+e.front+"/9p/files", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Protocol", "9p")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Errorf("handshake without a token: %s %q", res.Status, res.Header.Get("WWW-Authenticate"))
	}

	creds := filepath.Join(t.TempDir(), "credentials.json")
	e.login(t, creds, "demo-9p")
	ninep := func(args ...string) *exec.Cmd {
		c := exec.Command(e.ninep, append([]string{args[0], "-helper", e.hankoid}, args[1:]...)...)
		c.Env = e.environ("HANKOID_CREDENTIALS=" + creds)
		return c
	}

	// The client claims to be mallory; the backend sees alice.
	var stderr bytes.Buffer
	cat := ninep("cat", "-uname", "mallory", e.resource(), "whoami")
	cat.Stderr = &stderr
	out, err := cat.Output()
	if err != nil || strings.TrimSpace(string(out)) != "uname=alice aname=" {
		t.Fatalf("ninep cat: %v %q\n%s", err, out, stderr.String())
	}
	if !strings.Contains(stderr.String(), "9P-User: alice") {
		t.Errorf("ninep cat stderr: %s", stderr.String())
	}
	if !strings.Contains(e.log("ninep-serve"), `attach: uname="alice"`) {
		t.Errorf("backend log: %s", e.log("ninep-serve"))
	}
	t.Logf("whoami: %s", strings.TrimSpace(string(out)))

	// A held connection is closed with 4401 when the device is removed.
	hold := ninep("hold", e.resource())
	holdErr, _ := hold.StderrPipe()
	var holdOut bytes.Buffer
	hold.Stdout = &holdOut
	if err := hold.Start(); err != nil {
		t.Fatal(err)
	}
	attached := make(chan bool, 1)
	go func() {
		sc := bufio.NewScanner(holdErr)
		for sc.Scan() {
			if strings.Contains(sc.Text(), "attached") {
				attached <- true
			}
		}
	}()
	select {
	case <-attached:
	case <-time.After(15 * time.Second):
		hold.Process.Kill()
		t.Fatal("ninep hold didn't attach")
	}
	e.removeDevice(t, e.findDevice(t, "demo-9p").ID)
	done := make(chan error, 1)
	go func() { done <- hold.Wait() }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		hold.Process.Kill()
		t.Fatal("ninep hold still connected after the device was removed")
	}
	if !strings.HasPrefix(holdOut.String(), "closed: 4401") {
		t.Errorf("ninep hold: %q, want closed: 4401", holdOut.String())
	}

	// And it can't reconnect.
	stderr.Reset()
	cat = ninep("cat", e.resource(), "whoami")
	cat.Stderr = &stderr
	if out, err := cat.Output(); err == nil {
		t.Errorf("ninep cat after removal: %q", out)
	}
}
