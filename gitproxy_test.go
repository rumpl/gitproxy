package gitproxy

import (
	"context"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// world is a git server that needs a login, the proxy in front of it, and a
// clone made through the proxy.
type world struct {
	t      *testing.T
	proxy  *Proxy
	url    string
	origin string
	clone  string
	mu     sync.Mutex
	events []Event
	asked  func(Question) Answer
}

const secret = "the-real-login"

func newWorld(t *testing.T, rules string) *world {
	t.Helper()
	w := &world{t: t}
	root := t.TempDir()
	w.origin = filepath.Join(root, "o", "r.git")
	must(t, os.MkdirAll(w.origin, 0o700))
	w.git(w.origin, "init", "-q", "--bare", "-b", "main")
	for _, c := range []string{"http.receivepack=true", "uploadpack.allowFilter=true", "uploadpack.allowAnySHA1InWant=true"} {
		k, v, _ := strings.Cut(c, "=")
		w.git(w.origin, "config", k, v)
	}
	exe, err := exec.Command("git", "--exec-path").Output()
	must(t, err)
	backend := &cgi.Handler{Path: filepath.Join(strings.TrimSpace(string(exe)), "git-http-backend"), Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_GLOBAL=/dev/null"}, InheritEnv: []string{"PATH"}}
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if user, pass, _ := r.BasicAuth(); user != "x-access-token" || pass != secret {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		backend.ServeHTTP(rw, r)
	}))
	t.Cleanup(up.Close)
	file := filepath.Join(root, "token")
	must(t, os.WriteFile(file, []byte(secret+"\n"), 0o600))
	cfg, err := Load(strings.NewReader("upstreams: {test: {url: '" + up.URL + "', credential: {file: '" + file + "'}}}\ndefault: test\ndata: '" + filepath.Join(root, "data") + "'\naudit: {file: '" + filepath.Join(root, "audit") + "', required: true}\npolicies:\n  open: {rules: [{allow: [fetch, push]}]}\n  p:\n    rules:\n" + rules))
	must(t, err)
	w.proxy, err = New(t.Context(), cfg, Options{
		Audit: func(e Event) error { w.mu.Lock(); defer w.mu.Unlock(); w.events = append(w.events, e); return nil },
		Ask:   func(_ context.Context, q Question) (Answer, error) { return w.asked(q), nil },
	})
	must(t, err)
	t.Cleanup(func() { _ = w.proxy.Close() })
	front := httptest.NewServer(w.proxy)
	t.Cleanup(front.Close)
	w.url = strings.TrimPrefix(front.URL, "http://")
	seed := w.open("open", nil)
	w.commit("README.md", "hello\n", "first")
	w.git(w.clone, "push", "-q", seed, "HEAD:main")
	return w
}

// open clones as a new session.
func (w *world) open(policy string, vars map[string]List) string {
	w.t.Helper()
	token, err := w.proxy.Open(Session{Name: "me", Policy: policy, Vars: vars, Labels: map[string]string{"task": "t1"}})
	must(w.t, err)
	at := "http://x:" + token + "@" + w.url + "/o/r.git"
	w.clone = filepath.Join(w.t.TempDir(), "clone")
	w.git("", "clone", "-q", at, w.clone)
	return at
}

func (w *world) commit(file, text, message string) {
	w.t.Helper()
	at := filepath.Join(w.clone, file)
	must(w.t, os.MkdirAll(filepath.Dir(at), 0o700))
	must(w.t, os.WriteFile(at, []byte(text), 0o600))
	w.git(w.clone, "add", ".")
	w.git(w.clone, "commit", "-q", "-m", message)
}

func (w *world) try(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "GIT_AUTHOR_NAME=a", "GIT_AUTHOR_EMAIL=a@a", "GIT_COMMITTER_NAME=a", "GIT_COMMITTER_EMAIL=a@a")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (w *world) git(dir string, args ...string) string {
	w.t.Helper()
	out, err := w.try(dir, args...)
	if err != nil {
		w.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

// refused expects that a push fails with a message, and changes nothing.
func (w *world) refused(message string, args ...string) {
	w.t.Helper()
	before := w.git(w.origin, "for-each-ref")
	out, err := w.try(w.clone, append([]string{"push", "origin"}, args...)...)
	if err == nil || !strings.Contains(out, message) {
		w.t.Errorf("push %v: %v, wanted %q\n%s", args, err, message, out)
	}
	if after := w.git(w.origin, "for-each-ref"); after != before {
		w.t.Errorf("push %v changed the server: %s", args, after)
	}
}

func (w *world) pushed(args ...string) {
	w.t.Helper()
	w.git(w.clone, append([]string{"push", "origin"}, args...)...)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestPushRules(t *testing.T) {
	t.Parallel()
	w := newWorld(t, `
    - {allow: fetch}
    - {name: ci, deny: push, paths: .github/**, message: Leave the workflows alone.}
    - {deny: push, content: "BEGIN [A-Z ]*PRIVATE KEY", message: That is a key.}
    - {deny: push, file_over: 1KB, message: Too large.}
    - {deny: push, commit_message_lacks: "(?m)^Signed-off-by: ", message: Sign it off.}
    - {allow: [create, update], refs: "${branch}"}
    - {ask: force, refs: "${branch}"}
`)
	w.open("p", map[string]List{"branch": {"task/*"}})
	const signed = "\n\nSigned-off-by: a <a@a>"
	w.commit("a.txt", "a\n", "one"+signed)
	w.refused("This is not allowed.", "HEAD:main")
	w.pushed("HEAD:task/1")
	w.commit("a.txt", "b\n", "two"+signed)
	w.pushed("HEAD:task/1")

	// What is in the history counts, not only the last state.
	w.commit(".github/workflows/ci.yml", "x", "ci"+signed)
	w.git(w.clone, "rm", "-q", "-r", ".github")
	w.git(w.clone, "commit", "-q", "-m", "back"+signed)
	w.refused("Leave the workflows alone.", "HEAD:task/1")
	w.refused("Leave the workflows alone.", "HEAD:task/2")
	w.git(w.clone, "reset", "-q", "--hard", "HEAD~2")

	for text, message := range map[string]string{"-----BEGIN RSA PRIVATE KEY-----": "That is a key.", strings.Repeat("x", 2000): "Too large."} {
		w.commit("b.txt", text, "b"+signed)
		w.refused(message, "HEAD:task/1")
		w.git(w.clone, "reset", "-q", "--hard", "HEAD~1")
	}
	w.commit("b.txt", "b", "no sign-off")
	w.refused("Sign it off.", "HEAD:task/1")

	// One bad branch stops the good one.
	w.git(w.clone, "reset", "-q", "--hard", "HEAD~1")
	w.refused("another branch", "HEAD:task/3", "HEAD:main")
	w.refused("This is not allowed.", ":task/1")

	w.git(w.clone, "commit", "-q", "--amend", "-m", "two again"+signed)
	w.asked = func(q Question) Answer {
		if len(q.Updates) != 1 || q.Updates[0].Kind != "force" || q.Labels["task"] != "t1" || q.Updates[0].Files[0] != "a.txt" {
			t.Errorf("asked about %+v", q)
		}
		return Answer{Message: "Not today."}
	}
	w.refused("Not today.", "--force", "HEAD:task/1")
	w.asked = func(Question) Answer { return Answer{Allow: true} }
	w.pushed("--force", "HEAD:task/1")

	w.mu.Lock()
	defer w.mu.Unlock()
	rule := false
	for _, e := range w.events {
		rule = rule || e.Rule == "ci" && e.Decision == "deny" && e.Phase == "decided" && len(e.Updates) == 1
	}
	if !rule {
		t.Errorf("the log misses why a push was refused: %+v", w.events)
	}
	log, err := os.ReadFile(w.proxy.cfg.Audit.File)
	if err != nil || strings.Contains(string(log), secret) || strings.Contains(string(log), "gate_") || strings.Count(string(log), "\n") != len(w.events) {
		t.Errorf("the log file is wrong: %v", err)
	}
}

// A server offers the commits of its forks too, so a push can build on one that
// no branch of the repository leads to.
func TestPushOnACommitOfAFork(t *testing.T) {
	t.Parallel()
	w := newWorld(t, `
    - {allow: fetch}
    - {deny: push, paths: .github/**, message: Leave the workflows alone.}
    - {allow: push}
`)
	fork := filepath.Join(filepath.Dir(w.origin), "fork.git")
	w.git("", "clone", "-q", "--bare", w.origin, fork)
	w.open("p", nil)
	w.commit("upstream.txt", "x", "only in the fork")
	w.git(w.clone, "push", "-q", fork, "HEAD:main")
	w.commit("ours.txt", "x", "ours")
	must(t, os.WriteFile(filepath.Join(w.origin, "objects", "info", "alternates"), []byte(filepath.Join(fork, "objects")+"\n"), 0o600))
	w.pushed("HEAD~1:refs/heads/theirs", "HEAD:refs/heads/ours")

	// What comes from there is judged like the rest.
	w.commit(".github/workflows/ci.yml", "x", "ci")
	w.git(w.clone, "push", "-q", fork, "HEAD:main")
	w.commit("more.txt", "x", "more")
	w.refused("Leave the workflows alone.", "HEAD:refs/heads/more")
}

func TestRepositoriesAndTokens(t *testing.T) {
	t.Parallel()
	w := newWorld(t, "    - {allow: fetch, repos: other/*}\n")
	token, err := w.proxy.Open(Session{Name: "me", Policy: "p"})
	must(t, err)
	at := "@" + w.url + "/o/r.git"
	if out, err := w.try("", "ls-remote", "http://x:"+token+at); err == nil || !strings.Contains(out, "403") {
		t.Errorf("it may read another repository: %s", out)
	}
	w.proxy.CloseSession(token)
	if _, err := w.try("", "ls-remote", "http://x:"+token+at); err == nil {
		t.Error("a closed session still works")
	}
	for _, path := range []string{"/o/../r/info/refs", "/o/..%2f..%2fr/info/refs", "/o/r.git/config", "/o/r.git/info/refs"} {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, path, nil)
		open, err := w.proxy.Open(Session{Policy: "open"})
		must(t, err)
		r.SetBasicAuth("x", open)
		rec := httptest.NewRecorder()
		if w.proxy.ServeHTTP(rec, r); rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
}

func TestMistakes(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"polices: {}": "polices",
		"policies: {a: {rules: [{allow: fetch, refs: main}]}}":   "only be decided by its repository",
		"policies: {a: {rules: [{allow: pull}]}}":                "not one of",
		"policies: {a: {rules: [{allow: push, deny: fetch}]}}":   "exactly one",
		"policies: {a: {use: a}}":                                "uses itself",
		"policies: {a: {rules: [{deny: push, content: '('}]}}":   "missing closing",
		"clients: [{name: x, policy: nope, token: {env: HOME}}]": "no policy",
	} {
		if _, err := Load(strings.NewReader(text)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", text, err)
		}
	}
}
