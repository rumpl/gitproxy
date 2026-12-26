package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Entry is what every line of an audit log has.
type Entry struct {
	Time time.Time `json:"time"`
	// ID is the same for all lines about one request.
	ID string `json:"id"`
	// Phase is decided, before anything is sent on, or done.
	Phase   string            `json:"phase"`
	Client  string            `json:"client,omitempty"`
	Session string            `json:"session,omitempty"`
	Labels  map[string]string `json:"labels,omitempty"`
	Policy  string            `json:"policy,omitempty"`
	// Decision is what the client got: allow or deny. Rule decided it. Observed
	// is what would have been decided if the policy did not only observe.
	Decision Action `json:"decision,omitempty"`
	Observed Action `json:"observed,omitempty"`
	Asked    bool   `json:"asked,omitempty"`
	Rule     string `json:"rule,omitempty"`
	Message  string `json:"message,omitempty"`
	// Status is what the client got back, and Upstream what the server said.
	Status   int    `json:"status,omitempty"`
	Upstream int    `json:"upstream,omitempty"`
	In       int64  `json:"in,omitempty"`
	Out      int64  `json:"out,omitempty"`
	Millis   int64  `json:"ms,omitempty"`
	Error    string `json:"error,omitempty"`
}

// The phases of an entry.
const (
	Decided = "decided"
	Done    = "done"
)

// Audit says where the audit log goes.
type Audit struct {
	// File gets a line of JSON for each entry. It is started anew at MaxSize,
	// and Keep old ones stay.
	File    string `yaml:"file"`
	MaxSize Size   `yaml:"max_size"`
	Keep    int    `yaml:"keep"`
	Stdout  bool   `yaml:"stdout"`
	// Required refuses what changes something when it cannot be written down.
	Required bool `yaml:"required"`
	// SkipReads leaves out what only reads and was allowed.
	SkipReads bool `yaml:"skip_reads"`
}

// Log is an audit log.
type Log struct {
	cfg  Audit
	out  io.Writer
	hook func(any) error

	mu   sync.Mutex
	file *os.File
	size int64
}

// OpenLog opens a log. Out is used for Stdout, and hook, if any, gets all entries.
func OpenLog(cfg Audit, out io.Writer, hook func(any) error) (*Log, error) {
	l := &Log{cfg: cfg, out: out, hook: hook}
	if cfg.File == "" {
		return l, nil
	}
	if err := os.MkdirAll(filepath.Dir(cfg.File), 0o700); err != nil {
		return nil, fmt.Errorf("audit log: %w", err)
	}
	return l, l.open()
}

func (l *Log) open() error {
	f, err := os.OpenFile(l.cfg.File, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("audit log: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		return errors.Join(err, f.Close())
	}
	l.file, l.size = f, info.Size()
	return nil
}

// Write adds an entry. Only what fails while Required is set is an error.
func (l *Log) Write(entry any) error {
	line, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	err = l.write(append(line, '\n'))
	if l.hook != nil {
		err = errors.Join(err, l.hook(entry))
	}
	if !l.cfg.Required {
		return nil
	}
	return err
}

func (l *Log) write(line []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var err error
	if l.cfg.Stdout && l.out != nil {
		_, err = l.out.Write(line)
	}
	if l.cfg.File == "" {
		return err
	}
	if l.file == nil || l.cfg.MaxSize > 0 && l.size > 0 && l.size+int64(len(line)) > int64(l.cfg.MaxSize) {
		if errOpen := l.rotate(); errOpen != nil {
			return errors.Join(err, errOpen)
		}
	}
	n, errFile := l.file.Write(line)
	l.size += int64(n)
	return errors.Join(err, errFile)
}

func (l *Log) rotate() error {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
		keep := max(l.cfg.Keep, 1)
		for i := keep; i > 0; i-- {
			from := l.cfg.File
			if i > 1 {
				from = fmt.Sprintf("%s.%d", l.cfg.File, i-1)
			}
			if err := os.Rename(from, fmt.Sprintf("%s.%d", l.cfg.File, i)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("audit log: %w", err)
			}
		}
	}
	return l.open()
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// SkipReads reports whether reads that were allowed are left out.
func (l *Log) SkipReads() bool { return l.cfg.SkipReads }
