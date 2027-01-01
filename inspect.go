package gitproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// Update is one ref that a push changes.
type Update struct {
	Ref string `json:"ref"`
	Old string `json:"old"`
	New string `json:"new"`
	// Kind is create, update, force or delete.
	Kind string `json:"kind"`
	// Files are the changed ones, and Commits how many are new. They are only
	// known when a rule needs them.
	Files   []string `json:"files,omitempty"`
	Commits int      `json:"commits,omitempty"`

	commits []commit
	largest int64
	has     map[string]bool // which of the wanted contents were found
}

type commit struct {
	author, committer, message string
	parents                    int
	signed                     bool
}

const maxScanned = 32 << 20 // larger files are not searched

// inspector keeps the commits and folders of repositories, but not their files,
// to find out what a push changes.
type inspector struct {
	dir   string
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

func (i *inspector) lock(name string) func() {
	i.mu.Lock()
	if i.locks == nil {
		i.locks = map[string]*sync.Mutex{}
	}
	if i.locks[name] == nil {
		i.locks[name] = &sync.Mutex{}
	}
	l := i.locks[name]
	i.mu.Unlock()
	l.Lock()
	return l.Unlock
}

// look fills in what a push does. The pack is unpacked next to the repository,
// not into it, so that nothing of a push that was refused stays.
func (i *inspector) look(ctx context.Context, repo repository, login string, updates []*Update, pack string, contents []*regexp.Regexp) error {
	dir := filepath.Join(i.dir, "repos", repo.host, repo.name+".git")
	unlock := i.lock(dir)
	defer unlock()
	if err := i.fetch(ctx, dir, repo, login, updates); err != nil {
		return err
	}
	apart, err := os.MkdirTemp(dir, "push-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(apart) }()
	alone := git{dir: dir, env: []string{"GIT_OBJECT_DIRECTORY=" + apart}}
	both := git{dir: dir, env: []string{"GIT_OBJECT_DIRECTORY=" + apart, "GIT_ALTERNATE_OBJECT_DIRECTORIES=" + filepath.Join(dir, "objects")}}
	largest, has := int64(0), map[string]bool{}
	if info, err := os.Stat(pack); err == nil && info.Size() > 0 {
		in, err := os.Open(pack)
		if err != nil {
			return err
		}
		_, err = both.run(ctx, in, "index-pack", "--stdin")
		if err := errors.Join(err, in.Close()); err != nil {
			return fmt.Errorf("the pack cannot be read: %w", err)
		}
		if largest, has, err = alone.contents(ctx, contents); err != nil {
			return err
		}
	}
	if err := i.complete(ctx, both, alone, repo, login, updates); err != nil {
		return err
	}
	for _, u := range updates {
		if u.Kind == remove {
			continue
		}
		u.largest, u.has = largest, has
		if err := both.describe(ctx, u); err != nil {
			return fmt.Errorf("%s: %w", u.Ref, err)
		}
	}
	return nil
}

// fetch gets the commits that a push builds on.
func (i *inspector) fetch(ctx context.Context, dir string, repo repository, login string, updates []*Update) error {
	g := git{dir: dir}
	if _, err := os.Stat(filepath.Join(dir, "HEAD")); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		for _, args := range [][]string{
			{"init", "--quiet", "--bare"}, {"config", "remote.origin.url", repo.url},
			{"config", "core.repositoryFormatVersion", "1"}, {"config", "extensions.partialClone", "origin"},
			{"config", "remote.origin.promisor", "true"}, {"config", "remote.origin.partialCloneFilter", "blob:none"},
		} {
			if _, err := g.run(ctx, nil, args...); err != nil {
				return err
			}
		}
	}
	remote := git{dir: dir, env: loginEnv(repo.url, login)}
	if err := remote.get(ctx, "+HEAD:"+mainRef); err != nil {
		// An empty repository has no HEAD yet.
		if head, errList := remote.run(ctx, nil, "ls-remote", "origin", "HEAD"); errList != nil || head != "" {
			return fmt.Errorf("look at %s: %w", repo.name, err)
		}
	}
	for _, u := range updates {
		if isZero(u.Old) {
			continue
		}
		if _, err := g.run(ctx, nil, "cat-file", "-e", u.Old+"^{commit}"); err != nil {
			// When it is gone, the server refuses the push anyway.
			if err := remote.get(ctx, u.Old); err != nil {
				return fmt.Errorf("look at %s of %s: %w", u.Ref, repo.name, err)
			}
		}
	}
	return nil
}

// complete gets the commits that a push leaves out because the server has them,
// also when no branch here leads to them: they can come from a fork. They count
// as new like all that is not in the main branch.
func (i *inspector) complete(ctx context.Context, both, alone git, repo repository, login string, updates []*Update) error {
	needed := map[string]bool{}
	for _, u := range updates {
		if u.Kind != remove {
			needed[u.New] = true
		}
	}
	list, err := alone.run(ctx, nil, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)")
	if err != nil {
		return err
	}
	for line := range strings.Lines(list) {
		id, kind, _ := strings.Cut(strings.TrimSpace(line), " ")
		if kind != "commit" {
			continue
		}
		raw, err := alone.run(ctx, nil, "cat-file", "commit", id)
		if err != nil {
			return err
		}
		head, _, _ := strings.Cut(raw, "\n\n")
		for line := range strings.SplitSeq(head, "\n") {
			if parent, ok := strings.CutPrefix(line, "parent "); ok {
				needed[parent] = true
			}
		}
	}
	remote := git{dir: both.dir, env: loginEnv(repo.url, login)}
	for id := range needed {
		if _, err := both.run(ctx, nil, "cat-file", "-e", id); err == nil {
			continue
		}
		if err := remote.get(ctx, id); err != nil {
			return fmt.Errorf("look at what the push to %s builds on: %w", repo.name, err)
		}
	}
	return nil
}

// get fetches commits and folders, but no files.
func (g git) get(ctx context.Context, what ...string) error {
	_, err := g.run(ctx, nil, append([]string{"fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--filter=blob:none", "origin"}, what...)...)
	return err
}

const mainRef = "refs/gitproxy/main"

// describe finds the new commits of an update and what they change. A change
// that a later commit takes back counts too: it is in the history.
func (g git) describe(ctx context.Context, u *Update) error {
	// A tag can point to anything. Only commits have something to look at.
	kind, err := g.run(ctx, nil, "cat-file", "-t", u.New+"^{}")
	if err != nil {
		return err
	}
	if strings.TrimSpace(kind) != "commit" {
		return nil
	}
	known := []string{}
	if _, err := g.run(ctx, nil, "rev-parse", "--verify", "--quiet", mainRef); err == nil {
		known = append(known, "^"+mainRef)
	}
	if u.Kind == update {
		if _, err := g.run(ctx, nil, "merge-base", "--is-ancestor", u.Old, u.New); err != nil {
			u.Kind = force
		}
		known = append(known, "^"+u.Old)
	}
	// Only the names: a commit message could look like anything. A merge counts
	// as changing all that it brings in.
	out, err := g.run(ctx, nil, append([]string{"log", "-z", "-m", "--name-only", "--no-renames", "--format=", u.New}, append(known, "--")...)...)
	if err != nil {
		return err
	}
	files := map[string]bool{}
	for f := range strings.SplitSeq(out, "\x00") {
		if f = strings.TrimPrefix(f, "\n"); f != "" {
			files[f] = true
		}
	}
	for f := range files {
		u.Files = append(u.Files, f)
	}
	slices.Sort(u.Files)
	ids, err := g.run(ctx, nil, append([]string{"rev-list", u.New}, append(known, "--")...)...)
	if err != nil {
		return err
	}
	for id := range strings.FieldsSeq(ids) {
		raw, err := g.run(ctx, nil, "cat-file", "commit", id)
		if err != nil {
			return err
		}
		u.commits = append(u.commits, parseCommit(raw))
	}
	u.Commits = len(u.commits)
	return nil
}

func parseCommit(raw string) commit {
	head, message, _ := strings.Cut(raw, "\n\n")
	c := commit{message: message}
	who := func(s string) string { return s[:strings.LastIndex(s, ">")+1] }
	for line := range strings.SplitSeq(head, "\n") {
		key, value, _ := strings.Cut(line, " ")
		switch key {
		case "parent":
			c.parents++
		case "author":
			c.author = who(value)
		case "committer":
			c.committer = who(value)
		case "gpgsig", "gpgsig-sha256":
			c.signed = true
		}
	}
	return c
}

// contents looks at all files in a pack.
func (g git) contents(ctx context.Context, wanted []*regexp.Regexp) (largest int64, has map[string]bool, err error) {
	has = map[string]bool{}
	list, err := g.run(ctx, nil, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype) %(objectsize)")
	if err != nil {
		return 0, nil, err
	}
	var search bytes.Buffer
	for line := range strings.Lines(list) {
		f := strings.Fields(line)
		if len(f) != 3 || f[1] != "blob" {
			continue
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			return 0, nil, err
		}
		if largest = max(largest, size); size <= maxScanned {
			search.WriteString(f[0] + "\n")
		}
	}
	if len(wanted) == 0 || search.Len() == 0 {
		return largest, has, nil
	}
	cmd := g.command(ctx, "cat-file", "--batch")
	cmd.Stdin = &search
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return 0, nil, err
	}
	if err := cmd.Start(); err != nil {
		return 0, nil, err
	}
	err = eachFile(bufio.NewReader(pipe), func(data []byte) {
		for _, re := range wanted {
			has[re.String()] = has[re.String()] || re.Match(data)
		}
	})
	if err != nil {
		_ = cmd.Process.Kill()
	}
	return largest, has, errors.Join(err, cmd.Wait())
}

func eachFile(r *bufio.Reader, do func([]byte)) error {
	for {
		head, err := r.ReadString('\n')
		if errors.Is(err, io.EOF) {
			return nil
		}
		f := strings.Fields(head)
		if err != nil || len(f) != 3 {
			return fmt.Errorf("read a file of the push: %q, %w", head, err)
		}
		size, err := strconv.Atoi(f[2])
		if err != nil {
			return err
		}
		data := make([]byte, size+1) // and a line feed
		if _, err := io.ReadFull(r, data); err != nil {
			return err
		}
		do(data[:size])
	}
}

type git struct {
	dir string
	env []string
}

func (g git) command(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "core.quotePath=false", "-c", "gc.auto=0", "-c", "maintenance.auto=false"}, args...)...)
	cmd.Dir = g.dir
	// Nothing of whoever runs the proxy gets into this.
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + g.dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1", "LC_ALL=C"}, g.env...)
	return cmd
}

func (g git) run(ctx context.Context, in io.Reader, args ...string) (string, error) {
	cmd := g.command(ctx, args...)
	var out, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, &out, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out.String(), nil
}

// loginEnv gives git a login without showing it in the list of processes.
func loginEnv(url, login string) []string {
	if login == "" {
		return nil
	}
	return []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http." + url + ".extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(login))}
}
