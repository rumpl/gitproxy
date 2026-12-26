package gate

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// TokenOf returns the token a request comes with: as a bearer or token, or as
// the password of a basic login.
func TokenOf(r *http.Request) string {
	if _, password, ok := r.BasicAuth(); ok {
		return password
	}
	kind, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if strings.EqualFold(kind, "bearer") || strings.EqualFold(kind, "token") {
		return strings.TrimSpace(token)
	}
	return ""
}

// Counter counts what is read through it.
type Counter struct {
	io.Reader
	N atomic.Int64
}

func (c *Counter) Read(p []byte) (int, error) {
	n, err := c.Reader.Read(p)
	c.N.Add(int64(n))
	return n, err
}

// Admin lets others open and close sessions over HTTP.
type Admin struct {
	Token string
	Open  func(Session) (string, error)
	Close func(token string)
}

// ServeHTTP opens a session on POST /sessions and closes it on DELETE.
func (a Admin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if a.Token == "" || !Same(TokenOf(r), a.Token) {
		http.Error(w, "wrong admin token", http.StatusUnauthorized)
		return
	}
	var in struct {
		Session
		Seconds int    `json:"seconds"` // until it ends
		Token   string `json:"token"`   // to close
	}
	if r.URL.Path != "/sessions" {
		http.NotFound(w, r)
		return
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodPost:
		if in.Seconds > 0 {
			in.Expires = time.Now().Add(time.Duration(in.Seconds) * time.Second)
		}
		token, err := a.Open(in.Session)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"token": token})
	case http.MethodDelete:
		a.Close(in.Token)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "POST or DELETE", http.StatusMethodNotAllowed)
	}
}
