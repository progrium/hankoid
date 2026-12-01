package demo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestDesignProcessDemo is the design-process demo: in a scratch copy of design/, the tool lists
// and graphs the proposals, starts a draft, and check catches what the README says it catches.
func TestDesignProcessDemo(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not found")
	}
	dir := t.TempDir()
	tool := filepath.Join(t.TempDir(), "design")
	build := exec.Command("go", "build", "-o", tool, "./tools/design")
	build.Dir = ".."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	if err := os.CopyFS(filepath.Join(dir, "design"), os.DirFS("../design")); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=demo", "-c", "user.email=demo@example.com"}, args...)...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	git("add", ".")
	git("commit", "-q", "-m", "proposals")

	design := func(args ...string) (string, error) {
		t.Helper()
		cmd := exec.Command(tool, args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	mustDesign := func(args ...string) string {
		t.Helper()
		out, err := design(args...)
		if err != nil {
			t.Fatalf("design %v: %v\n%s", args, err, out)
		}
		return out
	}

	// What's there, and how it depends on each other.
	if out := mustDesign("check"); !strings.HasPrefix(out, "ok: ") {
		t.Errorf("check: %s", out)
	}
	if out := mustDesign("list", "--status", "implemented"); !strings.Contains(out, "device-sign-in") || strings.Contains(out, "wanix-linking") {
		t.Errorf("list --status implemented:\n%s", out)
	}
	if out := mustDesign("graph"); !strings.Contains(out, "p_oidc_postgres_store --> p_device_sign_in") {
		t.Errorf("graph:\n%s", out)
	}
	if out := mustDesign("log", "device-sign-in"); !strings.Contains(out, "implemented") {
		t.Errorf("log device-sign-in:\n%s", out)
	}

	// A new draft from the template passes check, and shows up as a draft.
	mustDesign("new", "demo-widget", "--title", "A demo widget", "--author", "demo")
	file := filepath.Join(dir, "design", "demo-widget.md")
	draft, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if out := mustDesign("check"); !strings.HasPrefix(out, "ok: ") {
		t.Errorf("check with the draft: %s", out)
	}
	if out := mustDesign("list", "--status", "draft"); !strings.Contains(out, "demo-widget") {
		t.Errorf("list --status draft:\n%s", out)
	}

	// check refuses what the rules forbid.
	for _, c := range []struct{ name, from, to, want string }{
		{"unknown dependency", "depends: []", "depends: [no-such-proposal]", "no-such-proposal"},
		{"dependency by issue number", "depends: []", "depends: [42]", "42"},
		{"implemented without branch main", "status: draft", "status: implemented", "main"},
		{"unknown status", "status: draft", "status: finished", "finished"},
	} {
		bad := strings.Replace(string(draft), c.from, c.to, 1)
		if bad == string(draft) {
			t.Fatalf("%s: %q not in the draft", c.name, c.from)
		}
		os.WriteFile(file, []byte(bad), 0o644)
		out, err := design("check")
		if err == nil || !strings.Contains(out, "error:") || !strings.Contains(out, c.want) {
			t.Errorf("%s: check passed or said the wrong thing: %v\n%s", c.name, err, out)
		}
	}
	os.WriteFile(file, draft, 0o644)
	if out := mustDesign("check"); !strings.HasPrefix(out, "ok: ") {
		t.Errorf("check after the fixes: %s", out)
	}
}
