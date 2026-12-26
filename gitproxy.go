// Package gitproxy is a git server in front of other git servers. It adds the
// login that clients do not have, decides by rules what they may do with it,
// and writes down all of it.
package gitproxy

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rumpl/gitproxy/internal/gate"
)

// Event is a line of the audit log.
type Event struct {
	gate.Entry
	Op      string    `json:"op"` // fetch or push
	Repo    string    `json:"repo"`
	Updates []*Update `json:"updates,omitempty"`
}

// Question is what somebody has to decide. Event says what about.
type Question struct {
	Event
	Vars map[string]List `json:"vars,omitempty"`
}

// Options are what only a program that uses the proxy as a library can set.
type Options struct {
	// Ask decides instead of the webhook.
	Ask func(context.Context, Question) (Answer, error)
	// Audit gets every event, besides the log.
	Audit  func(Event) error
	Stdout io.Writer
	Client *http.Client
}

// Proxy is an http.Handler that speaks git.
type Proxy struct {
	cfg      *Config
	opts     Options
	sessions gate.Sessions[policy]
	keys     map[string]*gate.Keychain
	log      *gate.Log
	inside   *inspector
	http     *http.Client
}

type repository struct{ host, name, url string }

// New returns a proxy. Close it to end its audit log.
func New(ctx context.Context, cfg *Config, opts Options) (*Proxy, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	p := &Proxy{cfg: cfg, opts: opts, keys: map[string]*gate.Keychain{}, http: opts.Client}
	if p.http == nil {
		p.http = &http.Client{}
	}
	for name, u := range cfg.Upstreams {
		p.keys[name] = gate.NewKeychain(u.Credential)
	}
	data := cfg.Data
	if data == "" {
		data = filepath.Join(os.TempDir(), "gitproxy")
	}
	p.inside = &inspector{dir: data}
	if err := os.MkdirAll(data, 0o700); err != nil {
		return nil, err
	}
	for _, c := range cfg.Clients {
		token, err := c.Token.Lookup(ctx)
		if err != nil {
			return nil, fmt.Errorf("client %s: %w", c.Name, err)
		}
		if _, err := p.open(c.Session, token); err != nil {
			return nil, fmt.Errorf("client %s: %w", c.Name, err)
		}
	}
	var hook func(any) error
	if opts.Audit != nil {
		hook = func(e any) error { return opts.Audit(e.(Event)) }
	}
	var err error
	p.log, err = gate.OpenLog(cfg.Audit, opts.Stdout, hook)
	return p, err
}

// Close ends the audit log.
func (p *Proxy) Close() error { return p.log.Close() }

// Open lets a client in and returns its token.
func (p *Proxy) Open(s Session) (string, error) { return p.open(s, "") }

// OpenWith lets a client in with rules of its own, which can use the policies of
// the configuration.
func (p *Proxy) OpenWith(s Session, own Policy) (string, error) { return p.openWith(s, own, "") }

// OpenToken is OpenWith for a token that exists, like that of another proxy.
func (p *Proxy) OpenToken(s Session, own Policy, token string) error {
	_, err := p.openWith(s, own, token)
	return err
}

func (p *Proxy) openWith(s Session, own Policy, token string) (string, error) {
	cfg := *p.cfg
	cfg.Policies = maps.Clone(cfg.Policies)
	if cfg.Policies == nil {
		cfg.Policies = map[string]Policy{}
	}
	const name = "of the session"
	cfg.Policies[name] = own
	rules, err := cfg.compile(name, s.Vars)
	if err != nil {
		return "", err
	}
	return p.sessions.Open(s, rules, token)
}

func (p *Proxy) open(s Session, token string) (string, error) {
	rules, err := p.cfg.compile(s.Policy, s.Vars)
	if err != nil {
		return "", err
	}
	return p.sessions.Open(s, rules, token)
}

// CloseSession ends a session.
func (p *Proxy) CloseSession(token string) { p.sessions.Close(token) }

// AdminHandler opens and closes sessions over HTTP, for who has the token.
func (p *Proxy) AdminHandler(token string) http.Handler {
	return gate.Admin{Token: token, Open: p.Open, Close: p.CloseSession}
}

// request is one request on its way through.
type request struct {
	*Proxy
	client *gate.Client[policy]
	repo   repository
	event  Event
	began  time.Time
	in     *gate.Counter
	w      http.ResponseWriter
	r      *http.Request
}

var repoRE = regexp.MustCompile(`^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+$`)

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	client := p.sessions.Find(gate.TokenOf(r), time.Now())
	if client == nil {
		w.Header().Set("WWW-Authenticate", `Basic realm="gitproxy"`)
		http.Error(w, "Your token is wrong or has expired.", http.StatusUnauthorized)
		return
	}
	path, service := route(r)
	repo, err := p.find(path)
	if service == "" || err != nil {
		http.Error(w, "There is no such repository here.", http.StatusNotFound)
		return
	}
	in := &gate.Counter{Reader: r.Body}
	q := &request{Proxy: p, client: client, repo: repo, began: time.Now(), in: in, w: w, r: r}
	q.event = Event{Repo: repo.host + "/" + repo.name, Op: fetch, Entry: gate.Entry{
		ID: rand.Text()[:12], Client: client.Name, Session: client.ID, Labels: client.Labels, Policy: client.Session.Policy,
	}}
	if service == receivePack {
		q.event.Op = push
	}
	switch {
	case r.Method == http.MethodGet && service == receivePack:
		q.announce()
	case r.Method == http.MethodPost && service == receivePack:
		q.push()
	default:
		q.fetch(service)
	}
}

const (
	uploadPack  = "git-upload-pack"
	receivePack = "git-receive-pack"
)

// route splits a path into the repository and what git wants from it.
func route(r *http.Request) (path, service string) {
	if path, ok := strings.CutSuffix(r.URL.Path, "/info/refs"); ok && r.Method == http.MethodGet {
		if s := r.URL.Query().Get("service"); s == uploadPack || s == receivePack {
			return path, s
		}
		return path, ""
	}
	for _, s := range []string{uploadPack, receivePack} {
		if path, ok := strings.CutSuffix(r.URL.Path, "/"+s); ok && r.Method == http.MethodPost {
			return path, s
		}
	}
	return "", ""
}

func (p *Proxy) find(path string) (repository, error) {
	name := strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	host := p.cfg.Default
	if first, rest, _ := strings.Cut(name, "/"); p.cfg.Upstreams[first].URL != "" {
		host, name = first, rest
	}
	u, ok := p.cfg.Upstreams[host]
	if !ok || !repoRE.MatchString(name) || slices.ContainsFunc(strings.Split(name, "/"), func(s string) bool { return strings.Trim(s, ".") == "" }) {
		return repository{}, errors.New("no such repository")
	}
	return repository{host: host, name: name, url: strings.TrimSuffix(u.URL, "/") + "/" + name + ".git"}, nil
}

// fetch lets the client read the repository, or not.
func (q *request) fetch(service string) {
	if !q.settle(q.client.Policy.decide(q.client, q.repo, nil), true) {
		return
	}
	res, err := q.send(service, q.in, q.r.ContentLength)
	if err != nil {
		q.fail(err)
		return
	}
	q.pass(res, res.Body)
}

// announce answers the question of git which branches there are, before a push.
func (q *request) announce() {
	if !q.client.Policy.mayPush(q.repo) {
		q.settle(gate.Verdict{Action: gate.Deny, Message: "You may not push to " + q.repo.name + "."}, true)
		return
	}
	q.event.Decision = gate.Allow
	res, err := q.send(receivePack, nil, 0)
	if err != nil {
		q.fail(err)
		return
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		q.pass(res, res.Body)
		return
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, 256<<20))
	if err != nil {
		q.fail(err)
		return
	}
	res.Header.Del("Content-Length")
	q.pass(res, bytes.NewReader(noThin(data)))
}

// push reads what a push wants to change, and decides before the server hears
// about it. When one ref is refused, all are.
func (q *request) push() {
	body, err := decoded(q.r, q.in)
	if err != nil {
		q.fail(err)
		return
	}
	cmds, err := readCommands(body)
	if err != nil {
		q.event.Decision, q.event.Message = gate.Deny, err.Error()
		q.refuse(http.StatusBadRequest, err.Error())
		return
	}
	pack, err := os.CreateTemp(q.inside.dir, "pack-")
	if err != nil {
		q.fail(err)
		return
	}
	defer func() { _ = pack.Close(); _ = os.Remove(pack.Name()) }()
	limit := cmp.Or(int64(q.cfg.MaxPush), 1<<30)
	size, err := io.Copy(pack, io.LimitReader(body, limit+1))
	if err != nil {
		q.fail(err)
		return
	}
	q.event.Updates = cmds.updates
	if len(cmds.updates) == 0 {
		// Git tries out the login like this before it sends something large.
		q.event.Decision = gate.Allow
		q.forward(cmds, pack, size)
		return
	}
	verdicts := map[*Update]gate.Verdict{}
	if size > limit {
		for _, u := range cmds.updates {
			verdicts[u] = gate.Verdict{Action: gate.Deny, Message: fmt.Sprintf("This push has more than %d MB.", limit>>20)}
		}
	} else {
		if q.client.Policy.inspect {
			if err := q.look(cmds.updates, pack.Name()); err != nil {
				q.fail(err)
				return
			}
		}
		for _, u := range cmds.updates {
			verdicts[u] = q.client.Policy.decide(q.client, q.repo, u)
		}
	}
	verdict := worst(cmds.updates, verdicts)
	if q.settle(verdict, false) {
		q.forward(cmds, pack, size)
		return
	}
	if q.event.Status != 0 {
		return // it has been answered
	}
	why := func(u *Update) string {
		if v := verdicts[u]; v.Action == gate.Deny || v.Action == gate.Ask {
			return cmp.Or(q.event.Message, "This is not allowed.")
		}
		return "Refused because of another branch in this push."
	}
	q.w.Header().Set("Content-Type", "application/x-git-receive-pack-result")
	q.w.Header().Set("Cache-Control", "no-cache")
	n, err := q.w.Write(refusal(cmds, why))
	q.done(http.StatusOK, int64(n), err)
}

func worst(updates []*Update, verdicts map[*Update]gate.Verdict) gate.Verdict {
	rank := map[gate.Action]int{gate.Allow: 0, gate.Ask: 1, gate.Deny: 2}
	v := verdicts[updates[0]]
	for _, u := range updates[1:] {
		if rank[verdicts[u].Action] > rank[v.Action] {
			v = verdicts[u]
		}
	}
	return v
}

func (q *request) look(updates []*Update, pack string) error {
	login, err := q.login(q.r.Context())
	if err != nil {
		return err
	}
	var contents []*regexp.Regexp
	for _, r := range q.client.Policy.rules {
		if r.content != nil {
			contents = append(contents, r.content)
		}
	}
	return q.inside.look(q.r.Context(), q.repo, login, updates, pack, contents)
}

func (q *request) forward(cmds commands, pack *os.File, size int64) {
	if _, err := pack.Seek(0, io.SeekStart); err != nil {
		q.fail(err)
		return
	}
	res, err := q.send(receivePack, io.MultiReader(bytes.NewReader(cmds.raw), pack), int64(len(cmds.raw))+size)
	if err != nil {
		q.fail(err)
		return
	}
	q.pass(res, res.Body)
}

func decoded(r *http.Request, body io.Reader) (io.Reader, error) {
	switch r.Header.Get("Content-Encoding") {
	case "":
		return body, nil
	case "gzip", "x-gzip":
		return gzip.NewReader(body)
	}
	return nil, errors.New("unknown content encoding")
}

// settle writes a decision down and reports whether to go on. When not, and
// respond is set, it tells the client.
func (q *request) settle(v gate.Verdict, respond bool) bool {
	ctx := q.r.Context()
	e := &q.event
	e.Rule, e.Message, e.Decision = v.Rule, v.Message, v.Action
	switch {
	case q.client.Policy.observe:
		e.Observed, e.Decision = v.Action, gate.Allow
	case v.Action == gate.Ask:
		e.Asked, e.Decision = true, gate.Deny
		a, err := q.ask(ctx)
		if err != nil {
			e.Error, a = err.Error(), Answer{Message: "Nobody could be asked."}
		}
		if e.Message = cmp.Or(a.Message, v.Message, "The answer was no."); a.Allow {
			e.Decision, e.Message = gate.Allow, a.Message
		}
	}
	if e.Decision == gate.Deny {
		e.Message = cmp.Or(e.Message, "This is not allowed.")
	}
	if e.Op == push {
		if err := q.write(gate.Decided); err != nil {
			q.fail(errors.New("the audit log cannot be written"))
			return false
		}
	}
	if e.Decision == gate.Allow {
		return true
	}
	if respond {
		q.refuse(http.StatusForbidden, e.Message)
	}
	return false
}

func (q *request) ask(ctx context.Context) (Answer, error) {
	question := Question{Event: q.event, Vars: q.client.Vars}
	if q.opts.Ask != nil {
		return q.opts.Ask(ctx, question)
	}
	return q.cfg.Ask.Ask(ctx, question)
}

func (q *request) login(ctx context.Context) (string, error) {
	token, err := q.keys[q.repo.host].Token(ctx)
	if err != nil || token == "" {
		return "", err
	}
	return cmp.Or(q.cfg.Upstreams[q.repo.host].User, "x-access-token") + ":" + token, nil
}

// send asks the server, with the real login.
func (q *request) send(service string, body io.Reader, length int64) (*http.Response, error) {
	ctx, at := q.r.Context(), q.repo.url+"/"+service
	if q.r.Method == http.MethodGet {
		at = q.repo.url + "/info/refs?service=" + service
	}
	req, err := http.NewRequestWithContext(ctx, q.r.Method, at, body)
	if err != nil {
		return nil, err
	}
	req.ContentLength = length
	for _, h := range []string{"Accept", "Accept-Encoding", "Content-Type", "Git-Protocol", "User-Agent"} {
		if v := q.r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	if service == uploadPack {
		if v := q.r.Header.Get("Content-Encoding"); v != "" {
			req.Header.Set("Content-Encoding", v)
		}
	} else {
		req.Header.Del("Accept-Encoding") // the answer is read here
	}
	login, err := q.login(ctx)
	if err != nil {
		return nil, err
	}
	if login != "" {
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(login)))
	}
	res, err := q.http.Do(req)
	if err != nil {
		return nil, err
	}
	if q.event.Upstream = res.StatusCode; res.StatusCode == http.StatusUnauthorized {
		q.keys[q.repo.host].Forget()
		// The client would think that its own token is wrong.
		return nil, errors.Join(errors.New("the server refused the login of the proxy"), res.Body.Close())
	}
	return res, nil
}

// pass hands the answer of the server on.
func (q *request) pass(res *http.Response, body io.Reader) {
	defer func() { _ = res.Body.Close() }()
	for _, h := range []string{"Content-Type", "Content-Encoding", "Content-Length", "Cache-Control", "Expires", "Pragma"} {
		if v := res.Header.Get(h); v != "" {
			q.w.Header().Set(h, v)
		}
	}
	q.w.WriteHeader(res.StatusCode)
	n, err := io.Copy(flusher{q.w, http.NewResponseController(q.w)}, body)
	q.done(res.StatusCode, n, err)
}

// flusher sends everything at once, so that progress shows up.
type flusher struct {
	io.Writer
	c *http.ResponseController
}

func (f flusher) Write(p []byte) (int, error) {
	n, err := f.Writer.Write(p)
	_ = f.c.Flush()
	return n, err
}

func (q *request) refuse(status int, message string) {
	http.Error(q.w, message, status)
	q.done(status, 0, nil)
}

func (q *request) fail(err error) {
	q.event.Error = err.Error()
	http.Error(q.w, "The git proxy could not do this. Its audit log says why: "+q.event.ID, http.StatusBadGateway)
	q.done(http.StatusBadGateway, 0, nil)
}

func (q *request) done(status int, out int64, err error) {
	q.event.Status, q.event.Out = status, out
	if err != nil {
		q.event.Error = err.Error()
	}
	if q.event.Op == fetch && q.event.Decision == gate.Allow && q.event.Error == "" && q.log.SkipReads() {
		return
	}
	_ = q.write(gate.Done) // it has happened already
}

func (q *request) write(phase string) error {
	e := q.event
	e.Time, e.Phase, e.In, e.Millis = time.Now(), phase, q.in.N.Load(), time.Since(q.began).Milliseconds()
	return q.log.Write(e)
}
