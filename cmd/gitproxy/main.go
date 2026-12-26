// Command gitproxy serves git repositories with somebody else's login.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rumpl/gitproxy"
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "gitproxy:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	path := flag.String("config", "gitproxy.yaml", "the configuration")
	check := flag.Bool("check", false, "only check the configuration")
	flag.Parse()
	cfg, err := gitproxy.LoadFile(*path)
	if err != nil || *check {
		return err
	}
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	p, err := gitproxy.New(ctx, cfg, gitproxy.Options{Stdout: os.Stdout})
	if err != nil {
		return err
	}
	servers := map[string]http.Handler{}
	if cfg.Listen != "" {
		servers[cfg.Listen] = p
	}
	if cfg.Admin.Listen != "" {
		token, err := cfg.Admin.Token.Lookup(ctx)
		if err != nil {
			return fmt.Errorf("admin token: %w", err)
		}
		servers[cfg.Admin.Listen] = p.AdminHandler(token)
	}
	if len(servers) == 0 {
		return errors.New("listen is not set")
	}
	failed := make(chan error, len(servers))
	for at, h := range servers {
		network, address := "tcp", at
		if socket, ok := strings.CutPrefix(at, "unix:"); ok {
			network, address = "unix", socket
		}
		l, err := new(net.ListenConfig).Listen(ctx, network, address)
		if err != nil {
			return errors.Join(err, p.Close())
		}
		s := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
		go func() { failed <- s.Serve(l) }()
		fmt.Fprintln(os.Stderr, "listening on", at)
		defer func() {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			_ = s.Shutdown(ctx)
		}()
	}
	select {
	case <-ctx.Done():
	case err = <-failed:
	}
	return errors.Join(err, p.Close())
}
