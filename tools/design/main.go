// Command design lists and checks the proposals under design/
// (design/README.md, design/design-process.md). Run it from the
// repository root as `go run ./tools/design <command>`.
//
// A proposal's frontmatter is a strict subset of YAML: one `key: value`
// per line, values are scalars or flow lists (`[a, b]`), with no blank
// lines, comments, nesting, quoting, or multi-line values.
package main

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

const usage = `usage: go run ./tools/design <command> [args]

  list [--status S] [--area A]    proposals, their status, and ready, in progress, stalled, or what they need
  ready                           accepted proposals with no branch whose dependencies are all implemented
  graph                           the dependency graph, as Mermaid
  new <slug> [--title T] [--author LOGIN]
                                  start a draft from design/TEMPLATE.md
  log <slug>                      its status and branch changes, from git
  check                           validate the proposals and the links to design/
`

// stalledDays is how long a branch can go without a commit before its
// work counts as stalled.
const stalledDays = 7

// Status is a proposal's stored status.
type Status string

const (
	Draft       Status = "draft"
	Proposed    Status = "proposed"
	Accepted    Status = "accepted"
	Declined    Status = "declined"
	Hold        Status = "hold"
	Implemented Status = "implemented"
	Superseded  Status = "superseded"
)

var statuses = []Status{Draft, Proposed, Accepted, Declined, Hold, Implemented, Superseded}

// closed reports whether the status is decided: nothing waits on it.
func (s Status) closed() bool {
	return s == Implemented || s == Declined || s == Superseded
}

// Proposal is one parsed design/<slug>.md.
type Proposal struct {
	// File is its name in design/.
	File string
	// Issue is its GitHub issue number, or 0.
	Issue        int
	Slug         string
	Title        string
	Status       Status
	Created      string
	Authors      []string
	Depends      []string
	Areas        []string
	Branch       []string
	SupersededBy string
	// Lines of depends, branch and superseded-by, for messages.
	dependsLine, branchLine, supersededLine int
	// Body is everything after the frontmatter; body line n is file line
	// bodyOffset+n.
	Body       string
	bodyOffset int
	// OK is false when the frontmatter had errors.
	OK bool
}

func (p Proposal) onMain() bool { return slices.Contains(p.Branch, "main") }

// Diags collects messages, as `file:line: text`.
type Diags struct {
	Errors, Warnings []string
}

func (d *Diags) err(format string, args ...any)  { d.Errors = append(d.Errors, fmt.Sprintf(format, args...)) }
func (d *Diags) warn(format string, args ...any) { d.Warnings = append(d.Warnings, fmt.Sprintf(format, args...)) }

// ---- frontmatter ----

var (
	knownKeys    = []string{"issue", "slug", "title", "status", "created", "authors", "depends", "areas", "branch", "superseded-by"}
	requiredKeys = []string{"slug", "title", "status", "created", "authors", "depends"}
	listKeys     = []string{"authors", "depends", "areas", "branch"}
)

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlnum(c byte) bool { return isLower(c) || isDigit(c) || (c >= 'A' && c <= 'Z') }

// validSlug: lowercase words of letters and digits joined by dashes, not
// all digits, which would read as an issue number.
func validSlug(s string) bool {
	if s == "" || s[0] == '-' || isID(s) {
		return false
	}
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '-':
			if prevDash {
				return false
			}
			prevDash = true
		case isLower(c) || isDigit(c):
			prevDash = false
		default:
			return false
		}
	}
	return !prevDash
}

// isID: all digits, an issue number rather than a slug.
func isID(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
			return false
		}
	}
	return true
}

func validDate(s string) bool {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i != 4 && i != 7 && !isDigit(s[i]) {
			return false
		}
	}
	m, _ := strconv.Atoi(s[5:7])
	d, _ := strconv.Atoi(s[8:10])
	return m >= 1 && m <= 12 && d >= 1 && d <= 31
}

// parse reads one proposal. file is its name in design/. Problems go to
// diags, and the result has OK false.
func parse(file, text string, diags *Diags) Proposal {
	p := Proposal{File: file, Status: Draft, OK: true}
	lines := strings.Split(text, "\n")
	if strings.TrimRight(lines[0], "\r") != "---" {
		diags.err("design/%s:1: no frontmatter (the file must start with ---)", file)
		p.OK = false
		return p
	}
	var seen, bad []string
	lineno := 1
	closed := false
	i := 1
	for ; i < len(lines); i++ {
		lineno++
		line := strings.TrimRight(lines[i], "\r")
		if line == "---" {
			closed = true
			i++
			break
		}
		if strings.Trim(line, " \t") == "" {
			diags.err("design/%s:%d: blank lines aren't allowed in the frontmatter", file, lineno)
			p.OK = false
			continue
		}
		if line[0] == '#' {
			diags.err("design/%s:%d: comments aren't allowed in the frontmatter", file, lineno)
			p.OK = false
			continue
		}
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			diags.err("design/%s:%d: not a `key: value` line", file, lineno)
			p.OK = false
			continue
		}
		key := line[:colon]
		value := strings.Trim(line[colon+1:], " \t")
		if key == "" || key[0] == ' ' || key[0] == '\t' {
			diags.err("design/%s:%d: nested or indented keys aren't supported", file, lineno)
			p.OK = false
			continue
		}
		if !slices.Contains(knownKeys, key) {
			diags.err("design/%s:%d: unknown key `%s`", file, lineno, key)
			p.OK = false
			continue
		}
		if slices.Contains(seen, key) {
			diags.err("design/%s:%d: duplicate key `%s`", file, lineno, key)
			p.OK = false
			continue
		}
		seen = append(seen, key)
		if value != "" && strings.IndexByte(`"'|>{`, value[0]) >= 0 {
			diags.err("design/%s:%d: `%s`: quoting, nesting, and multi-line values aren't supported", file, lineno, key)
			p.OK = false
			bad = append(bad, key)
			continue
		}
		if slices.Contains(listKeys, key) {
			items, ok := parseList(value)
			if !ok {
				diags.err("design/%s:%d: `%s` must be a list of plain words, such as [a, b]", file, lineno, key)
				p.OK = false
				bad = append(bad, key)
				continue
			}
			switch key {
			case "authors":
				p.Authors = items
			case "depends":
				p.Depends, p.dependsLine = items, lineno
			case "areas":
				p.Areas = items
			case "branch":
				p.Branch, p.branchLine = items, lineno
			}
			continue
		}
		if why := plainScalarProblem(value); why != "" {
			diags.err("design/%s:%d: `%s`: %s, which YAML would read differently", file, lineno, key, why)
			p.OK = false
			bad = append(bad, key)
			continue
		}
		switch key {
		case "issue":
			n, err := strconv.ParseUint(value, 10, 32)
			if err != nil || strings.HasPrefix(value, "+") {
				diags.err("design/%s:%d: `issue` must be an issue number, not `%s`", file, lineno, value)
				p.OK = false
			} else {
				p.Issue = int(n)
			}
		case "slug":
			p.Slug = value
			if !validSlug(value) {
				diags.err("design/%s:%d: bad slug `%s`: lowercase words of letters and digits joined by dashes, not all digits", file, lineno, value)
				p.OK = false
			}
		case "title":
			p.Title = value
		case "status":
			if slices.Contains(statuses, Status(value)) {
				p.Status = Status(value)
			} else {
				diags.err("design/%s:%d: unknown status `%s`", file, lineno, value)
				p.OK = false
			}
		case "created":
			p.Created = value
			if !validDate(value) {
				diags.err("design/%s:%d: `created` must be YYYY-MM-DD, not `%s`", file, lineno, value)
				p.OK = false
			}
		case "superseded-by":
			p.SupersededBy = value
			p.supersededLine = lineno
		}
	}
	if !closed {
		diags.err("design/%s: the frontmatter has no closing ---", file)
		p.OK = false
		return p
	}
	for _, k := range requiredKeys {
		if !slices.Contains(seen, k) {
			diags.err("design/%s: missing `%s`", file, k)
			p.OK = false
		}
	}
	if slices.Contains(seen, "title") && !slices.Contains(bad, "title") && p.Title == "" {
		diags.err("design/%s: `title` is empty", file)
		p.OK = false
	}
	if slices.Contains(seen, "authors") && !slices.Contains(bad, "authors") && len(p.Authors) == 0 {
		diags.err("design/%s: `authors` is empty", file)
		p.OK = false
	}
	p.Body = strings.Join(lines[i:], "\n")
	p.bodyOffset = lineno
	return p
}

// yamlWords are words YAML 1.1 or 1.2 reads as a boolean or null.
var yamlWords = []string{"y", "n", "yes", "no", "on", "off", "true", "false", "null", "~"}

// plainScalarProblem says why a scalar wouldn't read as the same plain
// string in YAML, or "" if it would. Values are never quoted, so these
// are refused instead.
func plainScalarProblem(v string) string {
	if v == "" {
		return ""
	}
	if strings.IndexByte("-?:,[]{}#&*!|>'\"%@`", v[0]) >= 0 && !(v[0] == '-' && len(v) > 1 && v[1] != ' ') {
		return "it starts with a YAML indicator"
	}
	if strings.Contains(v, ": ") || v[len(v)-1] == ':' {
		return "it has a colon followed by a space"
	}
	if strings.Contains(v, " #") {
		return "it has ` #`, which starts a comment"
	}
	for _, w := range yamlWords {
		if strings.EqualFold(v, w) {
			return "it's a word YAML reads as a boolean or null"
		}
	}
	return ""
}

// parseList reads `[a, b]`; ok is false if it isn't a flow list of plain
// words.
func parseList(value string) ([]string, bool) {
	if len(value) < 2 || value[0] != '[' || value[len(value)-1] != ']' {
		return nil, false
	}
	inner := strings.Trim(value[1:len(value)-1], " \t")
	if inner == "" {
		return nil, true
	}
	var out []string
	for _, item := range strings.Split(inner, ",") {
		t := strings.Trim(item, " \t")
		if t == "" {
			return nil, false
		}
		for i := 0; i < len(t); i++ {
			c := t[i]
			// `/` for branch names such as `claude/x`.
			if !(isAlnum(c) || c == '-' || c == '_' || c == '.' || c == '/') {
				return nil, false
			}
		}
		out = append(out, t)
	}
	return out, true
}

// isProposalFile: files in design/ that are proposals.
func isProposalFile(name string) bool {
	return strings.HasSuffix(name, ".md") && name != "README.md" && name != "TEMPLATE.md"
}

// scan reads and parses every proposal in design/ under root, in the
// rough order they were written: by created, then issue, then file.
func scan(root fs.FS, diags *Diags) ([]Proposal, error) {
	entries, err := fs.ReadDir(root, "design")
	if err != nil {
		return nil, err
	}
	var ps []Proposal
	for _, e := range entries {
		if !e.Type().IsRegular() || !isProposalFile(e.Name()) {
			continue
		}
		b, err := fs.ReadFile(root, "design/"+e.Name())
		if err != nil {
			return nil, err
		}
		ps = append(ps, parse(e.Name(), string(b), diags))
	}
	sort.SliceStable(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if a.Created != b.Created {
			return a.Created < b.Created
		}
		ai, bi := a.Issue, b.Issue
		if ai == 0 {
			ai = 1 << 31
		}
		if bi == 0 {
			bi = 1 << 31
		}
		if ai != bi {
			return ai < bi
		}
		return a.File < b.File
	})
	return ps, nil
}

// resolveRef looks a reference up by slug, or by issue number (digits),
// which the command line accepts but check refuses in a file. It returns
// -1 when nothing matches.
func resolveRef(ps []Proposal, ref string) int {
	if isID(ref) {
		n, _ := strconv.Atoi(ref)
		for i, p := range ps {
			if p.Issue != 0 && p.Issue == n {
				return i
			}
		}
		return -1
	}
	for i, p := range ps {
		if p.Slug == ref {
			return i
		}
	}
	return -1
}

type mark int

const (
	markOpen mark = iota
	markDone
	markWaived
	markNone
)

// item is one top-level item of a Done criteria checklist.
type item struct {
	line int // within the body, from 1
	mark mark
}

// doneCriteria returns the top-level list items of the `## Done criteria`
// section; found is false if there's no such section. Indented items,
// prose, and fenced code blocks are skipped.
func doneCriteria(body string) (items []item, found bool) {
	in, fence := false, false
	for n, raw := range strings.Split(body, "\n") {
		line := strings.TrimRight(raw, " \r")
		if strings.HasPrefix(strings.TrimLeft(line, " "), "```") {
			fence = !fence
		}
		if fence {
			continue
		}
		if strings.HasPrefix(line, "## ") {
			in = line[3:] == "Done criteria"
			found = found || in
			continue
		}
		if !in || !(strings.HasPrefix(line, "- ") || strings.HasPrefix(line, "* ")) {
			continue
		}
		rest := line[2:]
		m := markNone
		switch {
		case strings.HasPrefix(rest, "[ ] "):
			m = markOpen
		case strings.HasPrefix(rest, "[x] "):
			m = markDone
		case strings.HasPrefix(rest, "[~] "):
			m = markWaived
		}
		items = append(items, item{line: n + 1, mark: m})
	}
	return items, found
}

// hasSection reports whether the body has a `## <name>` heading.
func hasSection(body, name string) bool {
	for _, l := range strings.Split(body, "\n") {
		l = strings.TrimRight(l, " \r")
		if strings.HasPrefix(l, "## ") && l[3:] == name {
			return true
		}
	}
	return false
}

// ---- the repository ----

// Repo is the repository as the tool sees it.
type Repo struct {
	root fs.FS
	ps   []Proposal
	// files to check links in, relative to the root.
	files []string
	// branches maps each branch name to the age of its last commit, or is
	// nil when branches weren't read.
	branches map[string]time.Duration
}

func (r *Repo) resolve(ref string) int { return resolveRef(r.ps, ref) }

// loadGit loads the repository in the current directory: the files git
// tracks, and its local and origin branches.
func loadGit(diags *Diags) *Repo {
	r := &Repo{root: os.DirFS(".")}
	if out, err := run("git", "ls-files"); err == nil {
		r.files = strings.Fields(out)
	}
	if bs, err := gitBranches(); err == nil {
		r.branches = bs
	}
	r.load(diags)
	return r
}

// loadWalk loads a fixture tree: every file under root, and branch ages
// from a `.branches` file (`name days` per line).
func loadWalk(root fs.FS, diags *Diags) *Repo {
	r := &Repo{root: root}
	fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			r.files = append(r.files, p)
		}
		return nil
	})
	if b, err := fs.ReadFile(root, ".branches"); err == nil {
		r.branches = map[string]time.Duration{}
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			if days, err := strconv.Atoi(f[1]); err == nil {
				r.branches[f[0]] = time.Duration(days) * 24 * time.Hour
			}
		}
	}
	r.load(diags)
	return r
}

func (r *Repo) load(diags *Diags) {
	ps, err := scan(r.root, diags)
	if err != nil {
		diags.err("design/: %v", err)
		return
	}
	r.ps = ps
}

func gitBranches() (map[string]time.Duration, error) {
	out, err := run("git", "for-each-ref", "--format=%(refname) %(committerdate:unix)", "refs/heads", "refs/remotes/origin")
	if err != nil {
		return nil, err
	}
	now := time.Now().Unix()
	m := map[string]time.Duration{}
	for _, line := range strings.Split(out, "\n") {
		sp := strings.LastIndexByte(line, ' ')
		if sp < 0 {
			continue
		}
		ref := line[:sp]
		var name string
		switch {
		case strings.HasPrefix(ref, "refs/heads/"):
			name = ref[len("refs/heads/"):]
		case strings.HasPrefix(ref, "refs/remotes/origin/"):
			name = ref[len("refs/remotes/origin/"):]
		default:
			continue
		}
		if name == "HEAD" {
			continue
		}
		when, err := strconv.ParseInt(line[sp+1:], 10, 64)
		if err != nil {
			continue
		}
		age := time.Duration(now-when) * time.Second
		if old, ok := m[name]; !ok || age < old {
			m[name] = age
		}
	}
	return m, nil
}

// ---- check ----

// check validates everything check covers.
func check(r *Repo, diags *Diags) {
	ps := r.ps
	for i, p := range ps {
		if validSlug(p.Slug) && p.Slug+".md" != p.File {
			diags.err("design/%s: should be named design/%s.md", p.File, p.Slug)
		}
		for _, q := range ps[:i] {
			if p.Slug != "" && p.Slug == q.Slug {
				diags.err("design/%s: slug `%s` is also used by design/%s", p.File, p.Slug, q.File)
			}
			if p.Issue != 0 && p.Issue == q.Issue {
				diags.err("design/%s: issue #%d is also design/%s's", p.File, p.Issue, q.File)
			}
		}
		if p.Status == Proposed && p.Issue == 0 {
			diags.err("design/%s: proposed, but it has no `issue`; file one and set it", p.File)
		}
		if p.Issue == 0 && p.Slug != "" && isDigit(p.Slug[0]) {
			diags.err("design/%s: slug `%s` starts with a digit; start it with a letter", p.File, p.Slug)
		}
		if p.Status == Superseded && p.SupersededBy == "" {
			diags.err("design/%s: superseded, but `superseded-by` isn't set", p.File)
		}
		if p.Status != Superseded && p.SupersededBy != "" {
			diags.err("design/%s:%d: `superseded-by` is set, but the status is `%s`", p.File, p.supersededLine, p.Status)
		}
		if p.Status == Declined && !hasSection(p.Body, "Declined") {
			diags.err("design/%s: declined, but it has no `## Declined` section giving the reason", p.File)
		}

		// Branches.
		if p.Status == Implemented && !(len(p.Branch) == 1 && p.onMain()) {
			diags.err("design/%s: implemented, so `branch` must be [main]", p.File)
		}
		if p.Status != Implemented && p.onMain() {
			diags.err("design/%s:%d: `branch` has main, but the status is `%s`; main is only for implemented proposals", p.File, p.branchLine, p.Status)
		}
		if r.branches != nil {
			for _, b := range p.Branch {
				if _, ok := r.branches[b]; b != "main" && !ok {
					diags.warn("design/%s:%d: branch `%s` wasn't found; fetch it, or take it out of `branch` if it's gone", p.File, p.branchLine, b)
				}
			}
		}

		// Done criteria.
		if items, found := doneCriteria(p.Body); found {
			settled := 0
			for _, it := range items {
				switch it.mark {
				case markNone:
					diags.err("design/%s:%d: a Done criteria item must be a checkbox: `- [ ]`, `- [x]`, or `- [~] Waived: why`", p.File, p.bodyOffset+it.line)
				case markOpen:
					if p.Status == Implemented {
						diags.err("design/%s:%d: implemented, but this Done criteria item isn't checked; check it, or waive it with `- [~] Waived: why`", p.File, p.bodyOffset+it.line)
					}
				default:
					settled++
				}
			}
			if (p.Status == Proposed || p.Status == Accepted) && len(items) > 0 && settled == len(items) {
				diags.warn("design/%s: every Done criteria item is checked or waived, but it's `%s`; is it implemented?", p.File, p.Status)
			}
		}

		// References.
		for _, ref := range p.Depends {
			if isID(ref) {
				diags.err("design/%s:%d: depends on `%s`; refer to proposals by slug%s", p.File, p.dependsLine, ref, r.bySlug(ref))
				continue
			}
			j := r.resolve(ref)
			if j < 0 {
				diags.err("design/%s:%d: depends on `%s`, which isn't a proposal", p.File, p.dependsLine, ref)
				continue
			}
			q := ps[j]
			if j == i {
				diags.err("design/%s:%d: depends on itself", p.File, p.dependsLine)
			}
			if p.Status == Implemented && q.Status != Implemented {
				diags.err("design/%s: implemented, but its dependency %s is `%s`", p.File, q.Slug, q.Status)
			}
			if p.Status == Accepted && q.Status == Declined {
				diags.err("design/%s: accepted, but it depends on %s, which was declined", p.File, q.Slug)
			}
		}
		if ref := p.SupersededBy; ref != "" {
			if isID(ref) {
				diags.err("design/%s:%d: superseded by `%s`; refer to proposals by slug%s", p.File, p.supersededLine, ref, r.bySlug(ref))
			} else if r.resolve(ref) < 0 {
				diags.err("design/%s:%d: superseded by `%s`, which isn't a proposal", p.File, p.supersededLine, ref)
			}
		}
	}
	checkCycles(r, diags)
	checkLinks(r, diags)
}

// bySlug is ` (#N is `slug`)` for a number that's some proposal's issue.
func (r *Repo) bySlug(ref string) string {
	j := r.resolve(ref)
	if j < 0 {
		return ""
	}
	return fmt.Sprintf(" (#%s is `%s`)", ref, r.ps[j].Slug)
}

// checkCycles reports each dependency cycle once, as a path.
func checkCycles(r *Repo, diags *Diags) {
	color := make([]int, len(r.ps)) // 0 unvisited, 1 on the path, 2 done
	var path []int
	var visit func(i int)
	visit = func(i int) {
		color[i] = 1
		path = append(path, i)
		for _, ref := range r.ps[i].Depends {
			j := r.resolve(ref)
			if j < 0 || j == i { // self is reported as "depends on itself"
				continue
			}
			switch color[j] {
			case 1:
				start := slices.Index(path, j)
				var s strings.Builder
				for _, k := range path[start:] {
					s.WriteString(r.ps[k].Slug + " -> ")
				}
				s.WriteString(r.ps[j].Slug)
				diags.err("dependency cycle: %s", s.String())
			case 0:
				visit(j)
			}
		}
		path = path[:len(path)-1]
		color[i] = 2
	}
	for i := range r.ps {
		if color[i] == 0 {
			visit(i)
		}
	}
}

// ---- links ----

// linkChecked: Markdown files outside testdata directories, where
// fixtures hold broken links on purpose.
func linkChecked(p string) bool {
	if !strings.HasSuffix(p, ".md") {
		return false
	}
	return !(strings.HasPrefix(p, "testdata/") || strings.Contains(p, "/testdata/"))
}

func pathChar(c byte) bool { return isAlnum(c) || c == '_' || c == '.' || c == '/' || c == '-' }

// checkLinks fails on a link from a Markdown file to a file under design/
// that doesn't exist: a literal `design/<path>.md` that isn't part of a
// longer path or a URL, and a relative Markdown link whose target is
// under design/.
func checkLinks(r *Repo, diags *Diags) {
	exists := map[string]bool{}
	for _, f := range r.files {
		exists[f] = true
	}
	for _, p := range r.files {
		if !linkChecked(p) {
			continue
		}
		b, err := fs.ReadFile(r.root, p)
		if err != nil {
			continue
		}
		if strings.IndexByte(string(b[:min(len(b), 8000)]), 0) >= 0 {
			continue // binary
		}
		dir := path.Dir(p)
		if dir == "." {
			dir = ""
		}
		for n, line := range strings.Split(string(b), "\n") {
			lineno := n + 1
			seen := map[string]bool{}
			expect := func(target string) {
				if seen[target] {
					return
				}
				seen[target] = true
				if exists[target] || isDir(r.files, target) {
					return
				}
				diags.err("%s:%d: links to %s, which doesn't exist", p, lineno, target)
			}
			// Literal paths into design/.
			for pos := 0; ; {
				at := strings.Index(line[pos:], "design/")
				if at < 0 {
					break
				}
				at += pos
				pos = at + len("design/")
				if at > 0 && pathChar(line[at-1]) {
					continue
				}
				end := pos
				for end < len(line) && pathChar(line[end]) {
					end++
				}
				// Trailing dots end a sentence, not the path.
				for end > pos && line[end-1] == '.' {
					end--
				}
				target := line[at:end]
				if !strings.HasSuffix(target, ".md") || len(target) == len("design/.md") {
					continue
				}
				expect(normalize(target))
			}
			// Relative Markdown links.
			for pos := 0; ; {
				at := strings.Index(line[pos:], "](")
				if at < 0 {
					break
				}
				at += pos
				pos = at + 2
				end := pos
				for end < len(line) && strings.IndexByte(")# \t", line[end]) < 0 {
					end++
				}
				if end >= len(line) || (line[end] != ')' && line[end] != '#') {
					continue
				}
				target := line[pos:end]
				if target == "" || target[0] == '/' || target[0] == '<' {
					continue
				}
				if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
					continue
				}
				joined := target
				if dir != "" {
					joined = dir + "/" + target
				}
				joined = normalize(joined)
				if !strings.HasPrefix(joined, "design/") {
					continue
				}
				expect(joined)
			}
		}
	}
}

// isDir reports whether target is a directory holding some of files.
func isDir(files []string, target string) bool {
	t := strings.TrimRight(target, "/")
	for _, f := range files {
		if len(f) > len(t) && strings.HasPrefix(f, t) && f[len(t)] == '/' {
			return true
		}
	}
	return false
}

// normalize resolves `.` and `..` in a slash path and drops a trailing
// slash. A path that climbs above the root keeps its `..`.
func normalize(p string) string {
	var parts []string
	for _, part := range strings.Split(p, "/") {
		switch {
		case part == "" || part == ".":
		case part == ".." && len(parts) > 0 && parts[len(parts)-1] != "..":
			parts = parts[:len(parts)-1]
		default:
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, "/")
}

// ---- list, ready, graph ----

// state says what a proposal is doing or waiting for: in progress or
// stalled on its branch, ready, or its unimplemented dependencies.
func state(r *Repo, p Proposal) string {
	if p.Status.closed() {
		return ""
	}
	var out strings.Builder
	for _, b := range p.Branch {
		if out.Len() > 0 {
			out.WriteString("; ")
		}
		age, ok := r.branches[b]
		switch {
		case ok:
			days := int(age / (24 * time.Hour))
			if days > stalledDays {
				fmt.Fprintf(&out, "stalled on %s (%d days)", b, days)
			} else {
				fmt.Fprintf(&out, "in progress on %s", b)
			}
		case r.branches != nil:
			fmt.Fprintf(&out, "stalled: %s not found", b)
		default:
			fmt.Fprintf(&out, "on %s", b)
		}
	}
	first := true
	for _, ref := range p.Depends {
		j := r.resolve(ref)
		if j < 0 || r.ps[j].Status == Implemented {
			continue
		}
		if first && out.Len() > 0 {
			out.WriteString("; ")
		}
		if first {
			out.WriteString("needs ")
		} else {
			out.WriteString(", ")
		}
		out.WriteString(r.ps[j].Slug)
		first = false
	}
	if first && p.Status == Accepted && len(p.Branch) == 0 {
		out.WriteString("ready")
	}
	return out.String()
}

func isReady(r *Repo, p Proposal) bool {
	if p.Status != Accepted || len(p.Branch) > 0 {
		return false
	}
	for _, ref := range p.Depends {
		j := r.resolve(ref)
		if j < 0 || r.ps[j].Status != Implemented {
			return false
		}
	}
	return true
}

func listCmd(r *Repo, w io.Writer, status Status, area string, readyOnly bool) {
	rows := [][5]string{{"SLUG", "ISSUE", "STATUS", "STATE", "TITLE"}}
	for _, p := range r.ps {
		if status != "" && p.Status != status {
			continue
		}
		if area != "" && !slices.Contains(p.Areas, area) {
			continue
		}
		if readyOnly && !isReady(r, p) {
			continue
		}
		id := "-"
		if p.Issue != 0 {
			id = fmt.Sprintf("#%d", p.Issue)
		}
		st := state(r, p)
		if st == "" {
			st = "-"
		}
		rows = append(rows, [5]string{p.Slug, id, string(p.Status), st, p.Title})
	}
	var widths [4]int
	for _, row := range rows {
		for k := 0; k < 4; k++ {
			widths[k] = max(widths[k], len(row[k]))
		}
	}
	for _, row := range rows {
		for k := 0; k < 4; k++ {
			fmt.Fprint(w, row[k], strings.Repeat(" ", widths[k]-len(row[k])+2))
		}
		fmt.Fprintln(w, row[4])
	}
}

func nodeID(slug string) string { return "p_" + strings.ReplaceAll(slug, "-", "_") }

// graph prints the dependency graph as a Mermaid flowchart.
func graph(r *Repo, w io.Writer) {
	fmt.Fprint(w, `flowchart LR
  classDef draft stroke-dasharray: 4 3
  classDef accepted stroke-width: 2px
  classDef implemented fill:#dfd,stroke:#393
  classDef closed fill:#eee,stroke:#999,color:#777
`)
	for _, p := range r.ps {
		if p.Slug == "" {
			continue
		}
		class := map[Status]string{
			Draft: "draft", Proposed: "draft", Hold: "draft",
			Accepted: "accepted", Implemented: "implemented",
			Declined: "closed", Superseded: "closed",
		}[p.Status]
		fmt.Fprintf(w, "  %s[\"%s<br/>%s\"]:::%s\n", nodeID(p.Slug), p.Slug, p.Status, class)
	}
	for _, p := range r.ps {
		for _, ref := range p.Depends {
			if j := r.resolve(ref); j >= 0 {
				fmt.Fprintf(w, "  %s --> %s\n", nodeID(r.ps[j].Slug), nodeID(p.Slug))
			}
		}
	}
}

// ---- new ----

// fromTemplate is the template with its frontmatter replaced and its
// title filled in.
func fromTemplate(template, slug, title, author, date string) string {
	body := template
	if strings.HasPrefix(body, "---\n") {
		if end := strings.Index(body[4:], "\n---\n"); end >= 0 {
			body = body[4+end+5:]
		}
	}
	body = strings.ReplaceAll(body, "[Title]", title)
	return fmt.Sprintf("---\nslug: %s\ntitle: %s\nstatus: draft\ncreated: %s\nauthors: [%s]\ndepends: []\nareas: []\nbranch: []\n---\n%s", slug, title, date, author, body)
}

func titleFromSlug(slug string) string {
	s := strings.ReplaceAll(slug, "-", " ")
	return strings.ToUpper(s[:1]) + s[1:]
}

func newCmd(r *Repo, args []string) {
	var slug, title, author string
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--title" && i+1 < len(args):
			i++
			title = args[i]
		case args[i] == "--author" && i+1 < len(args):
			i++
			author = args[i]
		case slug == "" && args[i] != "" && args[i][0] != '-':
			slug = args[i]
		default:
			fail("new: unexpected `%s`\n%s", args[i], usage)
		}
	}
	if slug == "" {
		fail("new: which slug?\n%s", usage)
	}
	if !validSlug(slug) {
		fail("new: bad slug `%s`: lowercase words of letters and digits joined by dashes, not all digits", slug)
	}
	if isDigit(slug[0]) {
		fail("new: bad slug `%s`: start it with a letter", slug)
	}
	if r.resolve(slug) >= 0 {
		fail("new: `%s` is already a proposal", slug)
	}
	if title == "" {
		title = titleFromSlug(slug)
	}
	if why := plainScalarProblem(title); why != "" {
		fail("new: the title can't be used as is: %s, which YAML would read differently", why)
	}
	if author == "" {
		out, err := run("gh", "api", "user", "--jq", ".login")
		if err != nil {
			fail("new: couldn't get your GitHub login from gh; pass --author LOGIN")
		}
		author = strings.TrimSpace(out)
	}
	tmpl, err := os.ReadFile("design/TEMPLATE.md")
	if err != nil {
		fail("new: %v", err)
	}
	p := "design/" + slug + ".md"
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		fail("new: %v", err)
	}
	defer f.Close()
	if _, err := f.WriteString(fromTemplate(string(tmpl), slug, title, author, time.Now().Format(time.DateOnly))); err != nil {
		fail("new: %v", err)
	}
	fmt.Fprintln(os.Stderr, p)
}

// ---- log ----

// logCmd prints each commit that changed the proposal's status, branch,
// or issue, oldest first.
func logCmd(r *Repo, w io.Writer, args []string) {
	if len(args) != 1 {
		fail("log: which slug?\n%s", usage)
	}
	i := r.resolve(args[0])
	if i < 0 {
		fail("log: `%s` isn't a proposal", args[0])
	}
	// git can't combine --follow with --reverse, so the commits come
	// newest first and are printed the other way round.
	out, err := run("git", "log", "--follow", "--date=short", "--format=@@commit %h %ad %s", "-p", "--", "design/"+r.ps[i].File)
	if err != nil {
		fail("log: git log failed")
	}
	rows := strings.Split(strings.TrimRight(formatLog(out), "\n"), "\n")
	slices.Reverse(rows)
	for _, row := range rows {
		if row != "" {
			fmt.Fprintln(w, row)
		}
	}
}

func formatLog(gitlog string) string {
	var out strings.Builder
	head := ""
	var changes []string
	flush := func() {
		if head != "" && len(changes) > 0 {
			// `%h %ad %s` as `date hash  changes  (subject)`.
			parts := strings.SplitN(head, " ", 3)
			for len(parts) < 3 {
				parts = append(parts, "")
			}
			fmt.Fprintf(&out, "%s %s  %s  (%s)\n", parts[1], parts[0], strings.Join(changes, ", "), parts[2])
		}
	}
	for _, line := range strings.Split(gitlog, "\n") {
		if strings.HasPrefix(line, "@@commit ") {
			flush()
			head = line[len("@@commit "):]
			changes = nil
			continue
		}
		for _, key := range []string{"+status: ", "+branch: ", "+issue: "} {
			if strings.HasPrefix(line, key) {
				changes = append(changes, line[1:])
			}
		}
	}
	flush()
	return out.String()
}

// ---- main ----

// run runs a command and returns its stdout; it fails unless it exits 0.
func run(argv ...string) (string, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	return string(out), err
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "design: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	os.Exit(mainArgs(os.Args[1:]))
}

func mainArgs(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(os.Stderr, usage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	cmd, rest := args[0], args[1:]
	var diags Diags
	r := loadGit(&diags)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()

	if cmd == "check" {
		if len(rest) > 0 {
			fail("check: unexpected `%s`\n%s", rest[0], usage)
		}
		check(r, &diags)
		for _, m := range diags.Errors {
			fmt.Fprintf(os.Stderr, "error: %s\n", m)
		}
		for _, m := range diags.Warnings {
			fmt.Fprintf(os.Stderr, "warning: %s\n", m)
		}
		if len(diags.Errors) > 0 {
			return 1
		}
		fmt.Fprintf(w, "ok: %d proposals\n", len(r.ps))
		return 0
	}
	// Other commands work on what parsed, but say what didn't.
	for _, m := range diags.Errors {
		fmt.Fprintf(os.Stderr, "error: %s\n", m)
	}
	switch cmd {
	case "list":
		var status Status
		var area string
		for i := 0; i < len(rest); i++ {
			switch {
			case rest[i] == "--status" && i+1 < len(rest):
				i++
				status = Status(rest[i])
				if !slices.Contains(statuses, status) {
					fail("list: unknown status `%s`", rest[i])
				}
			case rest[i] == "--area" && i+1 < len(rest):
				i++
				area = rest[i]
			default:
				fail("list: unexpected `%s`\n%s", rest[i], usage)
			}
		}
		listCmd(r, w, status, area, false)
	case "ready":
		listCmd(r, w, "", "", true)
	case "graph":
		graph(r, w)
	case "new":
		newCmd(r, rest)
	case "log":
		logCmd(r, w, rest)
	default:
		fmt.Fprintf(os.Stderr, "design: unknown command `%s`\n%s", cmd, usage)
		return 2
	}
	return 0
}
