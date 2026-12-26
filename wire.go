package gitproxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// Git sends lines with their length in front of them. An empty one, the flush,
// ends a list.

const maxCommands = 1 << 20 // bytes of ref updates in one push

func readPacket(r io.Reader) (line []byte, flush bool, err error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, false, err
	}
	n, err := strconv.ParseUint(string(head[:]), 16, 16)
	switch {
	case err != nil:
		return nil, false, errors.New("this is not the git protocol")
	case n == 0:
		return nil, true, nil
	case n < 4:
		return nil, false, errors.New("unexpected packet in the git protocol")
	}
	line = make([]byte, n-4)
	_, err = io.ReadFull(r, line)
	return line, false, err
}

func packet(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

// commands are the ref updates of a push, and what git can do.
type commands struct {
	updates []*Update
	caps    []string
	raw     []byte // as they came
}

func (c commands) can(name string) bool { return slices.Contains(c.caps, name) }

func readCommands(r io.Reader) (commands, error) {
	var c commands
	var raw bytes.Buffer
	in := io.TeeReader(r, &raw)
	for {
		line, flush, err := readPacket(in)
		if err != nil {
			return c, err
		}
		if flush {
			c.raw = raw.Bytes()
			if c.can("push-options") && len(c.updates) > 0 {
				if err := skipOptions(in); err != nil {
					return c, err
				}
				c.raw = raw.Bytes()
			}
			return c, nil
		}
		if raw.Len() > maxCommands {
			return c, errors.New("this push updates too many refs")
		}
		text, caps, first := strings.Cut(string(line), "\x00")
		if first {
			c.caps = strings.Fields(caps)
		}
		fields := strings.SplitN(strings.TrimSuffix(text, "\n"), " ", 3)
		if len(fields) != 3 || !isObject(fields[0]) || !isObject(fields[1]) || !strings.HasPrefix(fields[2], "refs/") || strings.ContainsAny(fields[2], "\x00\n\r") {
			// Signed pushes and shallow clones have other lines. Nothing that is
			// not understood is let through.
			return c, fmt.Errorf("this kind of push is not supported: %.40q", text)
		}
		c.updates = append(c.updates, &Update{Old: fields[0], New: fields[1], Ref: fields[2], Kind: kindOf(fields[0], fields[1])})
	}
}

func skipOptions(r io.Reader) error {
	for {
		if _, flush, err := readPacket(r); err != nil || flush {
			return err
		}
	}
}

func kindOf(before, after string) string {
	switch {
	case isZero(after):
		return remove
	case isZero(before):
		return create
	}
	return update
}

func isZero(object string) bool { return strings.Trim(object, "0") == "" }

func isObject(s string) bool {
	return (len(s) == 40 || len(s) == 64) && strings.Trim(s, "0123456789abcdef") == ""
}

// refusal tells git that no ref was updated, and why.
func refusal(c commands, why func(*Update) string) []byte {
	var report strings.Builder
	report.WriteString(packet("unpack ok\n"))
	for _, u := range c.updates {
		report.WriteString(packet("ng " + u.Ref + " " + oneLine(why(u)) + "\n"))
	}
	report.WriteString("0000")
	if !c.can("side-band-64k") {
		return []byte(report.String())
	}
	var out strings.Builder
	for rest := report.String(); rest != ""; {
		n := min(len(rest), 60000)
		out.WriteString(packet("\x01" + rest[:n]))
		rest = rest[n:]
	}
	out.WriteString("0000")
	return []byte(out.String())
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// noThin adds a line to what the server says it can do. With it, git sends packs
// that can be read without the files they are based on.
func noThin(advertisement []byte) []byte {
	in := bytes.NewReader(advertisement)
	var out bytes.Buffer
	for {
		line, flush, err := readPacket(in)
		if err != nil {
			return advertisement
		}
		if flush {
			out.WriteString("0000")
			continue
		}
		if ref, caps, ok := strings.Cut(string(line), "\x00"); ok {
			out.WriteString(packet(ref + "\x00" + strings.TrimSuffix(caps, "\n") + " no-thin\n"))
			_, _ = in.WriteTo(&out)
			return out.Bytes()
		}
		out.WriteString(packet(string(line)))
	}
}
