package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCheckFixtures runs check over each fixture in testdata/check. A
// fixture is a txtar-style file: comment lines first, each `error: text`
// or `warning: text` that check must report (as a substring), then files
// as `-- path --` followed by their contents. The fixture must produce
// exactly the listed messages. A `.branches` file gives branch ages in
// days (`name days` per line); without one, branches aren't checked.
func TestCheckFixtures(t *testing.T) {
	names, err := filepath.Glob("testdata/check/*.txtar")
	if err != nil || len(names) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	for _, name := range names {
		t.Run(filepath.Base(name), func(t *testing.T) {
			b, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			var wantErr, wantWarn []string
			cur := ""
			var content strings.Builder
			write := func() {
				if cur == "" {
					return
				}
				p := filepath.Join(dir, filepath.FromSlash(cur))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content.String()), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			lines := strings.Split(string(b), "\n")
			if lines[len(lines)-1] == "" {
				lines = lines[:len(lines)-1]
			}
			for _, line := range lines {
				switch {
				case strings.HasPrefix(line, "-- ") && strings.HasSuffix(line, " --"):
					write()
					cur = line[3 : len(line)-3]
					content.Reset()
				case cur != "":
					content.WriteString(line + "\n")
				case strings.HasPrefix(line, "error: "):
					wantErr = append(wantErr, line[len("error: "):])
				case strings.HasPrefix(line, "warning: "):
					wantWarn = append(wantWarn, line[len("warning: "):])
				}
			}
			write()

			var diags Diags
			r := loadWalk(os.DirFS(dir), &diags)
			check(r, &diags)
			expectMessages(t, "error", wantErr, diags.Errors)
			expectMessages(t, "warning", wantWarn, diags.Warnings)
		})
	}
}

func expectMessages(t *testing.T, kind string, want, got []string) {
	t.Helper()
	ok := len(want) == len(got)
	for _, w := range want {
		found := false
		for _, g := range got {
			found = found || strings.Contains(g, w)
		}
		ok = ok && found
	}
	if !ok {
		t.Errorf("%ss don't match\n  want:\n    %s\n  got:\n    %s", kind, strings.Join(want, "\n    "), strings.Join(got, "\n    "))
	}
}

func TestParse(t *testing.T) {
	var d Diags
	p := parse("oci-push.md", `---
issue: 42
slug: oci-push
title: Pushing images to a registry
status: accepted
created: 2026-11-03
authors: [progrium]
depends: [43, prototype]
areas: []
superseded-by:
---

# Proposal: Pushing images to a registry
`, &d)
	if len(d.Errors) != 0 || !p.OK {
		t.Fatalf("errors: %v", d.Errors)
	}
	if p.Issue != 42 || len(p.Branch) != 0 || p.Status != Accepted || len(p.Depends) != 2 || p.Depends[1] != "prototype" || p.SupersededBy != "" {
		t.Fatalf("parsed %+v", p)
	}
	if !strings.HasPrefix(p.Body, "\n# Proposal") {
		t.Fatalf("body %q", p.Body)
	}
}

func TestPlainScalars(t *testing.T) {
	for v, bad := range map[string]bool{
		"Packs and executables": false,
		"Exports (--oci)":       false,
		"-x is fine":            false,
		"Prototype: h9x":        true,
		"#1 thing":              true,
		"a #b":                  true,
		"- item":                true,
		"ends:":                 true,
		"Yes":                   true,
		"null":                  true,
		"Yes, this":             false,
	} {
		if got := plainScalarProblem(v) != ""; got != bad {
			t.Errorf("plainScalarProblem(%q) = %v, want %v", v, got, bad)
		}
	}
}

func TestDoneCriteria(t *testing.T) {
	if _, found := doneCriteria("\n## Abstract\n\n- x\n"); found {
		t.Fatal("found a section that isn't there")
	}
	items, found := doneCriteria("\n## Done criteria\n\nProse.\n\n- [ ] a\n  - nested\n- [x] b\n- [~] Waived: c\n- d\n```\n- e\n```\n\n## Implementation\n\n- f\n")
	if !found || len(items) != 4 {
		t.Fatalf("items %v", items)
	}
	if items[0].mark != markOpen || items[1].mark != markDone || items[2].mark != markWaived || items[3].mark != markNone {
		t.Fatalf("marks %v", items)
	}
}

func TestSlugs(t *testing.T) {
	for s, ok := range map[string]bool{"oci-push": true, "h9-bump": true, "42": false, "a--b": false, "a-": false, "Big": false} {
		if validSlug(s) != ok {
			t.Errorf("validSlug(%q) != %v", s, ok)
		}
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{
		"design/./a.md":       "design/a.md",
		"spec/../design/a.md": "design/a.md",
		"design/../../x.md":   "../x.md",
		"design/":             "design",
	} {
		if got := normalize(in); got != want {
			t.Errorf("normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestState(t *testing.T) {
	day := 24 * time.Hour
	r := &Repo{
		branches: map[string]time.Duration{"fresh": 2 * day, "old": 12 * day},
		ps: []Proposal{
			{File: "a.md", Slug: "a", Status: Accepted},
			{File: "b.md", Slug: "b", Status: Accepted, Branch: []string{"fresh"}},
			{File: "c.md", Slug: "c", Status: Draft, Branch: []string{"old"}},
			{File: "d.md", Slug: "d", Status: Accepted, Branch: []string{"gone"}},
			{File: "e.md", Slug: "e", Status: Accepted, Depends: []string{"c"}},
		},
	}
	want := []string{"ready", "in progress on fresh", "stalled on old (12 days)", "stalled: gone not found", "needs c"}
	for i, p := range r.ps {
		if got := state(r, p); got != want[i] {
			t.Errorf("state(%s) = %q, want %q", p.Slug, got, want[i])
		}
	}
	if !isReady(r, r.ps[0]) || isReady(r, r.ps[1]) {
		t.Error("isReady")
	}
}

func TestFromTemplate(t *testing.T) {
	got := fromTemplate("---\nslug: x\n---\n\n# Proposal: [Title]\n", "oci-push", "Pushing images", "progrium", "2026-11-03")
	want := "---\nslug: oci-push\ntitle: Pushing images\nstatus: draft\ncreated: 2026-11-03\nauthors: [progrium]\ndepends: []\nareas: []\nbranch: []\n---\n\n# Proposal: Pushing images\n"
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestFormatLog(t *testing.T) {
	gitlog := `@@commit 4be5ab3 2026-11-07 design: draft oci-push

diff --git a/design/oci-push.md b/design/oci-push.md
+status: draft
+Some body text.
@@commit 0b1c2d3 2026-11-08 design: tidy oci-push
-old
+new
@@commit 196b924 2026-11-11 Push images to a registry
-status: accepted
+status: implemented
+branch: [main]
`
	want := "2026-11-07 4be5ab3  status: draft  (design: draft oci-push)\n2026-11-11 196b924  status: implemented, branch: [main]  (Push images to a registry)\n"
	if got := formatLog(gitlog); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
