package gitproxy

import (
	"slices"
	"time"

	"github.com/rumpl/gitproxy/internal/gate"
)

// decide returns what the first rule says that fits.
func (p policy) decide(c *gate.Client[policy], repo repository, u *Update) gate.Verdict {
	for _, r := range p.rules {
		if !r.repos.Match(repo.name) && !r.repos.Match(repo.host+"/"+repo.name) || !r.fits(u) {
			continue
		}
		if r.action != gate.Deny && !c.Take(r.name, r.Limit, time.Now()) {
			return gate.Verdict{Action: gate.Deny, Rule: r.name, Message: "This was done too often. Try again later."}
		}
		return gate.Verdict{Action: r.action, Rule: r.name, Message: r.Head.Message}
	}
	return gate.Verdict{Action: p.other}
}

// mayPush reports whether any push could be let through. Which one is not known
// yet when git asks for the branches.
func (p policy) mayPush(repo repository) bool {
	return p.observe || p.other != gate.Deny || slices.ContainsFunc(p.rules, func(r rule) bool {
		return r.action != gate.Deny && !slices.Equal(r.about, []string{fetch}) && (r.repos.Match(repo.name) || r.repos.Match(repo.host+"/"+repo.name))
	})
}

// fits checks everything but the repository. A fetch has no update.
func (r rule) fits(u *Update) bool {
	if u == nil {
		return slices.Contains(r.about, fetch)
	}
	if !slices.Contains(r.about, push) && !slices.Contains(r.about, u.Kind) || !r.refs.Match(u.Ref) {
		return false
	}
	if !r.paths.Empty() && !slices.ContainsFunc(u.Files, r.paths.Match) {
		return false
	}
	if !r.only.Empty() && slices.ContainsFunc(u.Files, func(f string) bool { return !r.only.Match(f) }) {
		return false
	}
	if r.FilesOver != nil && len(u.Files) <= *r.FilesOver || r.CommitsOver != nil && len(u.commits) <= *r.CommitsOver {
		return false
	}
	if r.FileOver != nil && u.largest <= int64(*r.FileOver) || r.content != nil && !u.has[r.content.String()] {
		return false
	}
	some := func(want bool, fits func(commit) bool) bool { return !want || slices.ContainsFunc(u.commits, fits) }
	return some(!r.author.Empty(), func(c commit) bool { return r.author.Match(c.author) }) &&
		some(!r.commit.Empty(), func(c commit) bool { return r.commit.Match(c.committer) }) &&
		some(r.message != nil, func(c commit) bool { return r.message.MatchString(c.message) }) &&
		some(r.lacks != nil, func(c commit) bool { return !r.lacks.MatchString(c.message) }) &&
		some(r.Merges, func(c commit) bool { return c.parents > 1 }) &&
		some(r.Unsigned, func(c commit) bool { return !c.signed })
}
