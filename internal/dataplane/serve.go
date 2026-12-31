package dataplane

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"sync"

	"github.com/zekihan/gatehouse/internal/snapshot"
)

type boundListener struct {
	socket net.Listener
	stop   context.CancelFunc
}

type listenerSet struct {
	ctx      context.Context //nolint:containedctx // Every socket shares the serving loop's lifetime, including those added later.
	bindIP   string
	active   map[uint16]boundListener
	failures chan error
	workers  sync.WaitGroup
}

// Serve binds the configured ports of a previously installed snapshot.
func (p *Plane) Serve(ctx context.Context, bindIP string) error {
	return p.ServeSnapshot(ctx, bindIP, nil)
}

// ServeSnapshot binds and publishes the initial snapshot together. Subsequent
// calls to Update can add and remove ports while existing sockets keep serving.
func (p *Plane) ServeSnapshot(
	ctx context.Context,
	bindIP string,
	initial *snapshot.Snapshot,
) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	group := &listenerSet{
		ctx:      ctx,
		bindIP:   bindIP,
		active:   make(map[uint16]boundListener),
		failures: make(chan error, 1),
	}
	//nolint:contextcheck // Snapshot compilation uses no request context.
	if err := p.start(group, initial); err != nil {
		return err
	}
	if p.opts.OnListening != nil {
		p.opts.OnListening()
	}
	var err error
	select {
	case err = <-group.failures:
	case <-ctx.Done():
	}

	p.serving.Store(false)
	cancel()
	// Exclude any in-progress commit before waiting on the worker group.
	p.updateMu.Lock()
	p.listeners = nil
	p.updateMu.Unlock()
	group.workers.Wait()
	return err
}

func (p *Plane) start(group *listenerSet, initial *snapshot.Snapshot) error {
	p.updateMu.Lock()
	defer p.updateMu.Unlock()
	if p.listeners != nil {
		return errors.New("data plane already serving")
	}
	next := p.state.Load()
	if initial != nil {
		var err error
		next, err = p.compile(initial)
		if err != nil {
			return err
		}
	}
	if next == nil {
		return errors.New("no snapshot")
	}
	if err := p.activate(next, group); err != nil {
		return err
	}
	p.listeners = group
	p.serving.Store(true)
	return nil
}

func (s *listenerSet) prepare(ports map[uint16]*edgePort) (map[uint16]net.Listener, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if len(ports) == 0 {
		return nil, errors.New("no snapshot listeners")
	}
	added := make(map[uint16]net.Listener)
	var cfg net.ListenConfig
	for _, number := range slices.Sorted(maps.Keys(ports)) {
		if _, found := s.active[number]; found {
			continue
		}
		addr := net.JoinHostPort(s.bindIP, strconv.Itoa(int(number)))
		listener, err := cfg.Listen(s.ctx, "tcp", addr)
		if err != nil {
			for _, socket := range added {
				_ = socket.Close()
			}
			return nil, fmt.Errorf("bind %s: %w", addr, err)
		}
		added[number] = listener
	}
	return added, nil
}

func (s *listenerSet) commit(p *Plane, ports map[uint16]*edgePort, added map[uint16]net.Listener) {
	for number, active := range s.active {
		if ports[number] == nil {
			active.stop()
			_ = active.socket.Close()
			delete(s.active, number)
		}
	}
	for number, socket := range added {
		ctx, stop := context.WithCancel(s.ctx)
		s.active[number] = boundListener{socket: socket, stop: stop}
		s.workers.Go(func() {
			defer stop()
			if err := p.serve(ctx, number, socket); err != nil && ctx.Err() == nil {
				select {
				case s.failures <- err:
				default:
				}
			}
		})
	}
}
