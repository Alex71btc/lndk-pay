package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	port := flag.Int("port", 18475, "prototype test port on 127.0.0.1")
	listenFD := flag.Int("listen-fd", 0, "private application listener descriptor")
	clientFD := flag.Int("client-fd", 0, "secured client listener descriptor")
	flag.Parse()
	managed := *listenFD != 0
	secured := *clientFD != 0
	if *port < 1 || *port > 65535 || secured && (!managed || *clientFD == *listenFD) {
		log.Fatal("invalid relay listener configuration")
	}
	var internal *localListener
	var err error
	if managed {
		internal, err = inheritedListener(*listenFD, true)
	} else {
		internal, err = listenLocal(*port)
	}
	if err != nil {
		log.Fatal(err)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var p *prototype
	var input *bufio.Scanner
	listeners := []*localListener{internal}
	if secured {
		client, err := inheritedListener(*clientFD, false)
		if err != nil {
			log.Fatal(err)
		}
		// Preserve the existing aggregate TCP budget and reserve room for the wallet worker.
		internal.limit = 4
		client.limit = maxConnections - internal.limit
		listeners = append(listeners, client)
		p = newSecuredRelay()
		input = bufio.NewScanner(os.Stdin)
		input.Buffer(make([]byte, 4096), 1<<20)
		if !input.Scan() || p.applyAccess(input.Bytes()) != nil {
			log.Fatal("missing initial relay access policy")
		}
		go p.receipts.broadcastChanges(ctx)
		go p.notifications.broadcastChanges(ctx)
	} else {
		p = newPrototype()
	}

	handlers := []http.Handler{p}
	if secured {
		handlers = append(handlers, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p.scopedHTTP(w, r, false)
		}))
	}
	done := make(chan error, len(listeners))
	servers := make([]*http.Server, 0, len(listeners))
	for i, listener := range listeners {
		srv := &http.Server{
			Handler: handlers[i], ConnContext: relayConnContext,
			ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8192,
		}
		servers = append(servers, srv)
		go func() { done <- srv.Serve(listener) }()
	}
	if managed {
		if secured {
			fmt.Println("ready-secured")
		} else {
			fmt.Println("ready")
		}
		go func() {
			if secured {
				_ = p.accessUpdates(input, os.Stdout)
			} else {
				// The application keeps the pipe open for exactly its own lifetime.
				_, _ = io.Copy(io.Discard, os.Stdin)
			}
			cancel()
		}()
	} else {
		fmt.Printf("local NWC prototype ws://%s (no production authorization)\n", internal.Addr())
	}
	select {
	case <-ctx.Done():
	case err = <-done:
	}
	for _, listener := range listeners {
		listener.closeClients()
	}
	stop, finish := context.WithTimeout(context.Background(), 5*time.Second)
	defer finish()
	for _, srv := range servers {
		if stopErr := srv.Shutdown(stop); stopErr != nil {
			log.Fatal(stopErr)
		}
	}
	if err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func inheritedListener(fd int, loopbackOnly bool) (*localListener, error) {
	if fd < 3 {
		return nil, fmt.Errorf("invalid listener descriptor")
	}
	file := os.NewFile(uintptr(fd), "nwc-relay-listener")
	defer file.Close()
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	addr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || loopbackOnly && !addr.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		listener.Close()
		return nil, fmt.Errorf("unexpected relay listener address")
	}
	return newLocalListener(listener), nil
}
