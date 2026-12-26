package gate

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPatterns(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		globs []string
		text  string
		want  bool
	}{
		{[]string{"docker/*"}, "Docker/agent", true},
		{[]string{"docker/*"}, "docker/a/b", false},
		{[]string{"**/*.pem"}, "a.pem", true},
		{[]string{"**/*.pem"}, "x/y/a.pem", true},
		{[]string{".github/**"}, ".github/workflows/ci.yml", true},
		{[]string{".github/**"}, "xgithub/a", false},
		{[]string{"refs/heads/**", "!refs/heads/main"}, "refs/heads/main", false},
		{[]string{"!refs/heads/main"}, "refs/heads/x/y", true},
		{[]string{"a.b"}, "aXb", false},
		{nil, "anything", true},
	} {
		p, err := Compile(c.globs, true)
		if err != nil || p.Match(c.text) != c.want {
			t.Errorf("%q matches %q: not %v, %v", c.globs, c.text, c.want, err)
		}
	}
}

func TestFill(t *testing.T) {
	t.Parallel()
	vars := map[string]List{"repos": {"a/b", "c/d"}, "branch": {"x"}, "none": {}}
	got, err := Fill([]string{"${repos}", "refs/heads/${branch}"}, vars)
	if err != nil || len(got) != 3 || got[1] != "c/d" || got[2] != "refs/heads/x" {
		t.Errorf("got %q, %v", got, err)
	}
	for _, bad := range []string{"${other}", "x/${other}", "x/${repos}"} {
		if got, err := Fill([]string{bad}, vars); err == nil {
			t.Errorf("%s became %q", bad, got)
		}
	}
	// A variable without values matches nothing, instead of everything.
	none, err := Fill([]string{"${none}"}, vars)
	if p, errGlob := Compile(none, false); err != nil || errGlob != nil || p.Match("a/b") {
		t.Errorf("%q, %v, %v", none, err, errGlob)
	}
}

func TestSessionsEnd(t *testing.T) {
	t.Parallel()
	var s Sessions[int]
	now := time.Now()
	token, err := s.Open(Session{Name: "a", Expires: now.Add(time.Minute)}, 1, "")
	if err != nil || s.Find(token, now) == nil || s.Find("", now) != nil || s.Find(token, now.Add(time.Hour)) != nil {
		t.Fatalf("%v", err)
	}
	token, _ = s.Open(Session{Name: "b"}, 1, "")
	c := s.Find(token, now)
	l := &Limit{Times: 1, Per: Duration(time.Minute)}
	if !c.Take("r", l, now) || c.Take("r", l, now) || !c.Take("r", l, now.Add(2*time.Minute)) {
		t.Error("the limit does not hold")
	}
	if s.Close(token); s.Find(token, now) != nil {
		t.Error("a closed session still works")
	}
}

func TestLogRotates(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "log", "audit.jsonl")
	l, err := OpenLog(Audit{File: file, MaxSize: 20, Keep: 2, Required: true}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for range 4 {
		if err := l.Write(map[string]string{"entry": "number"}); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]bool{file: true, file + ".1": true, file + ".2": true, file + ".3": false} {
		if _, err := os.Stat(name); (err == nil) != want {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}
