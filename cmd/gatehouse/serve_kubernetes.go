package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/zekihan/gatehouse/internal/controller"
	"github.com/zekihan/gatehouse/internal/dataplane"
	"github.com/zekihan/gatehouse/internal/observability"
	"github.com/zekihan/gatehouse/internal/snapshot"
)

func serveKubernetes(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("serve-kubernetes", flag.ContinueOnError)
	flags.SetOutput(stderr)
	bind := flags.String("bind", "", "edge listen IP")
	management := flags.String("management", ":8080", "readiness, state and metrics listen address")
	kubeconfig := flags.String(
		"kubeconfig",
		"",
		"Kubernetes config file (defaults to in-cluster credentials)",
	)
	options := controller.Options{
		PodName: os.Getenv(
			"POD_NAME",
		),
		PodUID:    os.Getenv("POD_UID"),
		Namespace: os.Getenv("POD_NAMESPACE"),
	}
	flags.StringVar(
		&options.PodSelector,
		"pod-selector",
		"",
		"label selector identifying this Gateway's replicas",
	)
	flags.StringVar(&options.ConfigMap, "config-map", "", "operator ConfigMap name")
	flags.StringVar(&options.Gateway, "gateway", "", "Gateway name")
	var policy policyFlags
	policy.register(flags)
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("serve-kubernetes accepts flags only")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	probe, err := policy.probe(*bind)
	if err != nil {
		return err
	}
	policies, closePolicies, err := policy.start(ctx, stderr)
	if err != nil {
		return err
	}
	defer closePolicies()
	return runKubernetes(ctx, stdout, options, policies, probe, *kubeconfig, *bind, *management)
}

func runKubernetes(
	ctx context.Context,
	stdout io.Writer,
	options controller.Options,
	policies edgePolicies,
	probe *routeProbe,
	kubeconfig, bind, management string,
) error {
	cfg, err := kubernetesConfig(kubeconfig)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failures := make(chan error, 3)
	runtime := &edgeRuntime{listening: make(chan struct{}, 1)}
	runtime.plane = dataplane.New(policies.options(dataplane.Options{
		AccessLog: stdout,
		OnListening: func() {
			runtime.serving.Store(true)
			runtime.listening <- struct{}{}
		},
	}))
	options.Serving = func() bool { return runtime.serving.Load() && runtime.plane.Ready() }
	options.Install = func(snap *snapshot.Snapshot) error { return runtime.install(ctx, snap, bind, failures) }
	rec, err := controller.New(cfg, options)
	if err != nil {
		return err
	}
	server, listener, err := managementServer(ctx, management, rec, runtime.plane, probe)
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()
	runtime.workers.Go(func() { failures <- server.Serve(listener) })
	runtime.workers.Go(func() { failures <- rec.Run(ctx) })
	select {
	case <-ctx.Done():
		err = nil
	case err = <-failures:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	cancel()
	err = errors.Join(err, server.Close())
	runtime.workers.Wait()
	return err
}

func kubernetesConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		return clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	return rest.InClusterConfig()
}

func managementServer(
	ctx context.Context,
	address string,
	rec *controller.Controller,
	proxy *dataplane.Plane,
	probe *routeProbe,
) (*http.Server, net.Listener, error) {
	var cfg net.ListenConfig
	listener, err := cfg.Listen(ctx, "tcp", address)
	if err != nil {
		return nil, nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if !rec.Ready() || !probe.check(r.Context()) {
			http.Error(w, "Not Ready", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(
		"GET /metrics",
		observability.MetricsHandler(proxy.WriteMetrics, rec.WriteMetrics),
	)
	mux.HandleFunc("GET /state", observability.StateHandler(func() observability.State {
		state := proxy.State()
		controllerState := rec.ObservabilityState()
		state.Controller = &controllerState
		state.Ready = rec.Ready()
		return state
	}))
	return &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}, listener, nil
}

// The controller serializes installs. One serving loop owns the sockets
// throughout all successful and rejected operator revisions.
type edgeRuntime struct {
	workers   sync.WaitGroup
	plane     *dataplane.Plane
	listening chan struct{}
	serving   atomic.Bool
}

//nolint:contextcheck // The data plane compiles snapshots without a request context.
func (e *edgeRuntime) install(
	ctx context.Context,
	snap *snapshot.Snapshot,
	bind string,
	failures chan<- error,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.serving.Load() {
		return e.plane.Update(snap)
	}
	stopped := make(chan error, 1)
	e.workers.Go(func() {
		err := e.plane.ServeSnapshot(ctx, bind, snap)
		started := e.serving.Swap(false)
		stopped <- err
		if started && err != nil && ctx.Err() == nil {
			failures <- err
		}
	})
	select {
	case <-e.listening:
		return nil
	case err := <-stopped:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}
