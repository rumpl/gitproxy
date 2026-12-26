package gitproxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/rumpl/gitproxy/internal/gate"
)

// These are shared with everything that uses the proxy as a library.
type (
	// Session lets one client in.
	Session = gate.Session
	// List is one or more strings.
	List = gate.List
	// Head is what all rules have in common.
	Head = gate.Head
	// Limit is how often a rule may be used.
	Limit = gate.Limit
	// Audit says where the audit log goes.
	Audit = gate.Audit
	// Credential says where the real login comes from.
	Credential = gate.Credential
	// Webhook asks somebody over HTTP.
	Webhook = gate.Webhook
	// Answer is what a person says to a question.
	Answer = gate.Answer
	// Duration is a time like 10m.
	Duration = gate.Duration
	// Size is a number of bytes like 10MB.
	Size = gate.Size
)

// Config is everything that can be set.
type Config struct {
	// Listen is where the program serves git, and Admin where sessions can be
	// opened. A library user serves the Proxy itself.
	Listen string `yaml:"listen"`
	Admin  Admin  `yaml:"admin"`
	// Data is where the proxy keeps what it needs to look into pushes.
	Data string `yaml:"data"`
	// Upstreams are the servers behind the proxy, by host name. A path that does
	// not start with one of them goes to Default.
	Upstreams map[string]Upstream `yaml:"upstreams"`
	Default   string              `yaml:"default"`
	Policies  map[string]Policy   `yaml:"policies"`
	// Clients are sessions that always exist.
	Clients []Client `yaml:"clients"`
	Ask     Webhook  `yaml:"ask"`
	Audit   Audit    `yaml:"audit"`
	// MaxPush is the largest push. The usual is 1GB.
	MaxPush Size `yaml:"max_push"`
}

// Admin is where others open sessions.
type Admin struct {
	Listen string     `yaml:"listen"`
	Token  Credential `yaml:"token"`
}

// Upstream is a git server.
type Upstream struct {
	URL string `yaml:"url"`
	// User goes with the credential. The usual is x-access-token, as GitHub has it.
	User       string     `yaml:"user"`
	Credential Credential `yaml:"credential"`
}

// Client is a session with a token from the outside.
type Client struct {
	Session `yaml:",inline"`
	Token   Credential `yaml:"token"`
}

// Policy is a list of rules. The first one that fits decides.
type Policy struct {
	// Use puts the rules of other policies before its own.
	Use   List   `yaml:"use"`
	Rules []Rule `yaml:"rules"`
	// Else is for what no rule fits. The usual is deny.
	Else gate.Action `yaml:"else"`
	// Observe lets everything through, and logs what would have been decided.
	Observe bool `yaml:"observe"`
}

// Rule says what may be done: fetch, push, or only some pushes, which are
// create, update, force and delete. All conditions have to be true.
type Rule struct {
	Head `yaml:",inline"`
	// Repos are globs for owner/name, or host/owner/name.
	Repos List `yaml:"repos"`
	// Refs are globs for full names like refs/heads/main. A name without refs/
	// is a branch.
	Refs List `yaml:"refs"`
	// Paths fits when one changed file does, OnlyPaths when all do.
	Paths     List `yaml:"paths"`
	OnlyPaths List `yaml:"only_paths"`
	// FilesOver and CommitsOver fit when there are more.
	FilesOver   *int `yaml:"files_over"`
	CommitsOver *int `yaml:"commits_over"`
	// FileOver fits when a pushed file is larger.
	FileOver *Size `yaml:"file_over"`
	// Content fits when a pushed file has this regular expression.
	Content string `yaml:"content"`
	// These fit when one new commit does. Author and Committer are globs for
	// "Name <email>", Message and MessageLacks regular expressions.
	Author       List   `yaml:"author"`
	Committer    List   `yaml:"committer"`
	Message      string `yaml:"commit_message"`
	MessageLacks string `yaml:"commit_message_lacks"`
	Merges       bool   `yaml:"merges"`
	Unsigned     bool   `yaml:"unsigned"`
}

const (
	fetch  = "fetch"
	push   = "push"
	create = "create"
	update = "update"
	force  = "force"
	remove = "delete"
)

var operations = []string{fetch, push, create, update, force, remove}

// Load reads a configuration.
func Load(r io.Reader) (*Config, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	c := &Config{}
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("read the configuration: %w", err)
	}
	return c, c.Validate()
}

// LoadFile reads a configuration file. A ~ at the start of a path is the home.
func LoadFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Load(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, p := range []*string{&c.Data, &c.Audit.File} {
		if rest, ok := strings.CutPrefix(*p, "~/"); ok {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, err
			}
			*p = filepath.Join(home, rest)
		}
	}
	return c, nil
}

// Validate finds mistakes, all at once.
func (c *Config) Validate() error {
	var errs []error
	for name, u := range c.Upstreams {
		if at, err := url.Parse(u.URL); err != nil || at.Host == "" || at.User != nil {
			errs = append(errs, fmt.Errorf("upstream %s: %q is not a URL without a login", name, u.URL))
		}
	}
	if _, ok := c.Upstreams[c.Default]; !ok && c.Default != "" {
		errs = append(errs, fmt.Errorf("default: there is no upstream %q", c.Default))
	}
	for name, p := range c.Policies {
		if p.Else != "" && p.Else != gate.Allow && p.Else != gate.Deny && p.Else != gate.Ask {
			errs = append(errs, fmt.Errorf("policy %s: else must be allow, deny or ask", name))
		}
		rules, err := c.rules(name, nil)
		if err != nil {
			errs = append(errs, err)
		}
		for i, r := range rules {
			// The variables are only known later. Any value finds the mistakes.
			if _, err := compile(r, i, nil); err != nil {
				errs = append(errs, fmt.Errorf("policy %s: %w", name, err))
			}
		}
	}
	for _, s := range c.Clients {
		if _, ok := c.Policies[s.Policy]; !ok {
			errs = append(errs, fmt.Errorf("client %s: there is no policy %q", s.Name, s.Policy))
		}
		if !s.Token.Set() {
			errs = append(errs, fmt.Errorf("client %s has no token", s.Name))
		}
	}
	return errors.Join(errs...)
}

// rules returns the rules of a policy after those that it uses.
func (c *Config) rules(name string, seen []string) ([]Rule, error) {
	p, ok := c.Policies[name]
	if !ok {
		return nil, fmt.Errorf("there is no policy %q", name)
	}
	if slices.Contains(seen, name) {
		return nil, fmt.Errorf("policy %s uses itself", name)
	}
	var all []Rule
	for _, other := range p.Use {
		more, err := c.rules(other, append(seen, name))
		if err != nil {
			return nil, err
		}
		all = append(all, more...)
	}
	return append(all, p.Rules...), nil
}

// policy is a Policy with the variables of a session filled in.
type policy struct {
	rules   []rule
	other   gate.Action
	observe bool
	inspect bool // a rule needs to see what is in a push
}

type rule struct {
	Rule
	name    string
	action  gate.Action
	about   []string
	repos   gate.Patterns
	refs    gate.Patterns
	paths   gate.Patterns
	only    gate.Patterns
	author  gate.Patterns
	commit  gate.Patterns
	message *regexp.Regexp
	lacks   *regexp.Regexp
	content *regexp.Regexp
}

func (c *Config) compile(name string, vars map[string]List) (policy, error) {
	if vars == nil {
		vars = map[string]List{}
	}
	rules, err := c.rules(name, nil)
	if err != nil {
		return policy{}, err
	}
	p := policy{other: c.Policies[name].Else, observe: c.Policies[name].Observe}
	if p.other == "" {
		p.other = gate.Deny
	}
	for i, r := range rules {
		one, err := compile(r, i, vars)
		if err != nil {
			return p, fmt.Errorf("policy %s: %w", name, err)
		}
		p.inspect = p.inspect || one.looksInside()
		p.rules = append(p.rules, one)
	}
	return p, nil
}

func compile(r Rule, i int, vars map[string]List) (rule, error) {
	out := rule{Rule: r, name: r.Name}
	if out.name == "" {
		out.name = fmt.Sprintf("%d", i+1)
	}
	var err error
	if out.action, out.about, err = r.Action(); err != nil {
		return out, err
	}
	for _, op := range out.about {
		if !slices.Contains(operations, op) {
			return out, fmt.Errorf("rule %s: %q is not one of %s", out.name, op, strings.Join(operations, ", "))
		}
	}
	refs := slices.Clone(r.Refs)
	for i, ref := range refs {
		name, not := strings.CutPrefix(ref, "!")
		if !strings.HasPrefix(name, "refs/") && !strings.HasPrefix(name, "**") {
			name = "refs/heads/" + name
		}
		if refs[i] = name; not {
			refs[i] = "!" + name
		}
	}
	for _, one := range []struct {
		to   *gate.Patterns
		from []string
		fold bool
	}{{&out.repos, r.Repos, true}, {&out.refs, refs, false}, {&out.paths, r.Paths, true}, {&out.only, r.OnlyPaths, false}, {&out.author, r.Author, true}, {&out.commit, r.Committer, true}} {
		texts := one.from
		if vars != nil {
			if texts, err = gate.Fill(one.from, vars); err != nil {
				return out, fmt.Errorf("rule %s: %w", out.name, err)
			}
		}
		if *one.to, err = gate.Compile(texts, one.fold); err != nil {
			return out, fmt.Errorf("rule %s: %w", out.name, err)
		}
	}
	for _, one := range []struct {
		to   **regexp.Regexp
		from string
	}{{&out.message, r.Message}, {&out.lacks, r.MessageLacks}, {&out.content, r.Content}} {
		if one.from == "" {
			continue
		}
		if *one.to, err = regexp.Compile(one.from); err != nil {
			return out, fmt.Errorf("rule %s: %w", out.name, err)
		}
	}
	if len(r.Refs) > 0 || out.looksInside() {
		if slices.Contains(out.about, fetch) {
			return out, fmt.Errorf("rule %s: a fetch can only be decided by its repository", out.name)
		}
	}
	return out, nil
}

// looksInside reports whether the rule depends on the commits of a push.
func (r rule) looksInside() bool {
	return !r.paths.Empty() || !r.only.Empty() || !r.author.Empty() || !r.commit.Empty() || r.message != nil || r.lacks != nil || r.content != nil ||
		r.FilesOver != nil || r.CommitsOver != nil || r.FileOver != nil || r.Merges || r.Unsigned || slices.Contains(r.about, force) || slices.Contains(r.about, update)
}
