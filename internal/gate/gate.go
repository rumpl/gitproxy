// Package gate has what a proxy needs to let somebody do some things with a
// login that is not theirs: sessions, rules, credentials and an audit log.
package gate

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Action is what a rule does with a request.
type Action string

// The actions. Ask leaves the decision to a person.
const (
	Allow Action = "allow"
	Deny  Action = "deny"
	Ask   Action = "ask"
)

// List is one or more strings. In YAML, one needs no brackets.
type List []string

// UnmarshalYAML implements yaml.Unmarshaler.
func (l *List) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = List{n.Value}
		return nil
	}
	var all []string
	if err := n.Decode(&all); err != nil {
		return err
	}
	*l = all
	return nil
}

// Duration is a time.Duration like "10m".
type Duration time.Duration

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	*d = Duration(v)
	return err
}

// Or returns the duration, or another one when it is not set.
func (d Duration) Or(other time.Duration) time.Duration {
	return cmp.Or(time.Duration(d), other)
}

// Size is a number of bytes like "10MB".
type Size int64

// UnmarshalYAML implements yaml.Unmarshaler.
func (s *Size) UnmarshalYAML(n *yaml.Node) error {
	text, unit := strings.ToUpper(strings.TrimSpace(n.Value)), int64(1)
	for suffix, size := range map[string]int64{"KB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30} {
		if rest, ok := strings.CutSuffix(text, suffix); ok {
			text, unit = strings.TrimSpace(rest), size
		}
	}
	v, err := strconv.ParseInt(text, 10, 64)
	if err != nil || v < 0 {
		return fmt.Errorf("line %d: %q is not a size like 10MB", n.Line, n.Value)
	}
	*s = Size(v * unit)
	return nil
}

// Head is the part that all rules have in common. Exactly one of Allow, Deny and
// Ask says what the rule is about.
type Head struct {
	Name  string `yaml:"name"`
	Allow List   `yaml:"allow"`
	Deny  List   `yaml:"deny"`
	Ask   List   `yaml:"ask"`
	// Message is what the client is told when the answer is no.
	Message string `yaml:"message"`
	// Limit is how often a session may use this rule.
	Limit *Limit `yaml:"limit"`
}

// Limit allows a number of requests in a time.
type Limit struct {
	Times int      `yaml:"times"`
	Per   Duration `yaml:"per"`
}

// Action returns what the rule does, and with what.
func (h Head) Action() (Action, List, error) {
	var action Action
	var about List
	for a, l := range map[Action]List{Allow: h.Allow, Deny: h.Deny, Ask: h.Ask} {
		if len(l) == 0 {
			continue
		}
		if action != "" {
			return "", nil, fmt.Errorf("rule %q needs exactly one of allow, deny and ask", h.Name)
		}
		action, about = a, l
	}
	if action == "" {
		return "", nil, fmt.Errorf("rule %q needs one of allow, deny and ask", h.Name)
	}
	if h.Limit != nil && (h.Limit.Times < 1 || h.Limit.Per <= 0) {
		return "", nil, fmt.Errorf("rule %q: a limit needs times and per", h.Name)
	}
	return action, about, nil
}

// Verdict is what the rules say about a request.
type Verdict struct {
	Action  Action
	Rule    string
	Message string
}

// Patterns are globs. * and ? stay within a part of a path, ** does not. One
// that starts with ! excludes what the others match.
type Patterns struct{ yes, no []*regexp.Regexp }

// Compile reads globs. With fold, upper and lower case are the same.
func Compile(globs []string, fold bool) (Patterns, error) {
	var p Patterns
	for _, g := range globs {
		if g == "" {
			return p, fmt.Errorf("an empty pattern matches nothing")
		}
		rest, not := strings.CutPrefix(g, "!")
		re, err := glob(rest, fold)
		if err != nil {
			return p, fmt.Errorf("pattern %q: %w", g, err)
		}
		if not {
			p.no = append(p.no, re)
		} else {
			p.yes = append(p.yes, re)
		}
	}
	return p, nil
}

// Empty reports whether there are no patterns at all.
func (p Patterns) Empty() bool { return len(p.yes)+len(p.no) == 0 }

// Match reports whether s fits. Without patterns, everything does.
func (p Patterns) Match(s string) bool {
	fits := func(re *regexp.Regexp) bool { return re.MatchString(s) }
	return (len(p.yes) == 0 || slices.ContainsFunc(p.yes, fits)) && !slices.ContainsFunc(p.no, fits)
}

func glob(g string, fold bool) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("(?s)^")
	if fold {
		b.WriteString("(?i)")
	}
	for len(g) > 0 {
		switch {
		case strings.HasPrefix(g, "**/"):
			b.WriteString("(?:.*/)?")
			g = g[3:]
		case strings.HasPrefix(g, "**"):
			b.WriteString(".*")
			g = g[2:]
		case g[0] == '*':
			b.WriteString("[^/]*")
			g = g[1:]
		case g[0] == '?':
			b.WriteString("[^/]")
			g = g[1:]
		default:
			end := strings.IndexAny(g[1:], "*?") + 1
			if end == 0 {
				end = len(g)
			}
			b.WriteString(regexp.QuoteMeta(g[:end]))
			g = g[end:]
		}
	}
	return regexp.Compile(b.String() + "$")
}

// Fill puts the variables of a session into texts: ${name}. A text that is only
// a variable becomes as many texts as the variable has values.
func Fill(texts []string, vars map[string]List) ([]string, error) {
	var out []string
	for _, t := range texts {
		if name, ok := strings.CutPrefix(strings.TrimSuffix(t, "}"), "${"); ok && strings.HasSuffix(t, "}") && !strings.Contains(name, "${") {
			values, ok := vars[name]
			if !ok {
				return nil, fmt.Errorf("the session does not set %q", name)
			}
			if len(values) == 0 {
				// No value must not turn into no condition.
				values = List{"\x00"}
			}
			out = append(out, values...)
			continue
		}
		var err error
		out = append(out, variable.ReplaceAllStringFunc(t, func(m string) string {
			values := vars[m[2:len(m)-1]]
			if len(values) != 1 {
				err = fmt.Errorf("%s in %q needs exactly one value", m, t)
				return ""
			}
			return values[0]
		}))
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

var variable = regexp.MustCompile(`\$\{[A-Za-z0-9_]+\}`)
