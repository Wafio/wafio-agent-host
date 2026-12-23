// Command fakecp is a control plane for the bench lab: the AgentControl stream
// with mutual TLS for one host agent, and an admin listener the lab tools use
// to push policy and to read what arrived. It keeps nothing on disk but the
// certificates it makes for the agent.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"

	"github.com/wafio/wafio-agent-host/internal/benchlab/cpadmin"
	agentv1 "github.com/wafio/wafio-cp-backend/shared/agentpb"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fakecp:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		grpcAddr  = flag.String("listen", "127.0.0.1:9090", "gRPC listen address")
		adminAddr = flag.String("admin", "127.0.0.1:9091", "admin listen address")
		pkiDir    = flag.String("pki-dir", "", "directory for the CA and the agent's client certificate")
		hostKey   = flag.String("host-key", "bench-host-key", "host key the agent must present")
		filter    = flag.String("filter", filterBuiltin, "trace forward filter to send: builtin (what a new host gets) or empty")
	)
	flag.Parse()
	if *pkiDir == "" {
		return errors.New("--pki-dir is required")
	}
	pk, err := newPKI()
	if err != nil {
		return err
	}
	if err := pk.write(*pkiDir); err != nil {
		return err
	}
	fm, err := forwardFilter(*filter)
	if err != nil {
		return err
	}
	counts := newCounters()
	srv := &server{hostKey: *hostKey, filter: fm, counts: counts, hub: &hub{}}
	srv.profile.Store(cpadmin.ProfileDefault)

	lis, err := net.Listen("tcp", *grpcAddr)
	if err != nil {
		return err
	}
	admin, err := net.Listen("tcp", *adminAddr)
	if err != nil {
		return err
	}
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(pk.tlsConfig())), grpc.MaxRecvMsgSize(16<<20))
	agentv1.RegisterAgentControlServer(gs, srv)
	go func() { log.Fatalf("admin: %v", http.Serve(admin, adminMux(srv, counts))) }()
	fmt.Println("fakecp ready")
	return gs.Serve(countListener{Listener: lis, k: counts})
}

func adminMux(srv *server, counts *counters) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /counts", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, counts.snapshot(), nil)
	})
	mux.HandleFunc("POST /push/state", func(w http.ResponseWriter, r *http.Request) {
		profile := r.URL.Query().Get("profile")
		var block []string
		if ip := r.URL.Query().Get("block"); ip != "" {
			block = strings.Split(ip, ",")
		}
		if profile == "" {
			profile, _ = srv.profile.Load().(string)
		} else {
			srv.profile.Store(profile)
		}
		s, err := srv.pushState(profile, block)
		reply(w, s, err)
	})
	mux.HandleFunc("POST /push/policies", func(w http.ResponseWriter, r *http.Request) {
		s, err := srv.pushPolicies(r.URL.Query().Get("set"))
		reply(w, s, err)
	})
	mux.HandleFunc("POST /push/raw", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			reply(w, nil, err)
			return
		}
		s, err := srv.pushRaw(body)
		reply(w, s, err)
	})
	return mux
}

func reply(w http.ResponseWriter, v any, err error) {
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		log.Printf("admin reply: %v", err)
	}
}
