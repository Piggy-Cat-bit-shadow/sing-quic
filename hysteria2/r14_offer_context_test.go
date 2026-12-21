package hysteria2

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

type r14OfferClassKey struct{}
type r14OfferHeldKey struct{}

type r14OfferDialer struct {
	calls       atomic.Int32
	entered     chan struct{}
	release     chan struct{}
	enteredOnce sync.Once
	releaseOnce sync.Once
	ctxCh       chan context.Context
	err         error
}

func newR14OfferDialer() *r14OfferDialer {
	return &r14OfferDialer{
		entered: make(chan struct{}),
		release: make(chan struct{}),
		ctxCh:   make(chan context.Context, 1),
	}
}

func (d *r14OfferDialer) releaseDial() {
	d.releaseOnce.Do(func() { close(d.release) })
}

func (d *r14OfferDialer) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	d.calls.Add(1)
	d.enteredOnce.Do(func() { close(d.entered) })
	select {
	case d.ctxCh <- ctx:
	default:
	}
	select {
	case <-d.release:
		return nil, d.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (d *r14OfferDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

func TestRound14Hysteria2_SharedOfferPreservesTriggeringContextValues(t *testing.T) {
	dialer := newR14OfferDialer()
	dialer.err = net.ErrClosed
	defer dialer.releaseDial()
	hookCtxs := make(chan context.Context, 1)
	var admissions, finished atomic.Int32
	client := &Client{
		ctx:    context.Background(),
		dialer: dialer,
		admitCreation: func(ctx context.Context, create func(context.Context) error) error {
			admissions.Add(1)
			hookCtxs <- ctx
			err := create(ctx)
			finished.Add(1)
			return err
		},
	}
	firstBase, cancelFirst := context.WithCancel(context.Background())
	defer cancelFirst()
	triggerCtx := context.WithValue(firstBase, r14OfferClassKey{}, "interactive")
	triggerCtx = context.WithValue(triggerCtx, r14OfferHeldKey{}, true)
	firstDone := make(chan error, 1)
	go func() {
		_, err := client.offer(triggerCtx)
		firstDone <- err
	}()
	var hookCtx context.Context
	select {
	case hookCtx = <-hookCtxs:
	case <-time.After(2 * time.Second):
		t.Fatal("admission hook was not called")
	}
	if got := hookCtx.Value(r14OfferClassKey{}); got != "interactive" {
		t.Fatalf("admission context class = %v, want triggering interactive value", got)
	}
	if got := hookCtx.Value(r14OfferHeldKey{}); got != true {
		t.Fatalf("admission context lost the held-permit marker: %v", got)
	}
	if _, hasDeadline := hookCtx.Deadline(); hasDeadline {
		t.Fatal("shared offer context inherited the triggering caller's deadline")
	}
	select {
	case <-dialer.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("creation dial did not start")
	}
	dialCtx := <-dialer.ctxCh
	if got := dialCtx.Value(r14OfferClassKey{}); got != "interactive" {
		t.Fatalf("dial context class = %v, want triggering interactive value", got)
	}
	if got := dialCtx.Value(r14OfferHeldKey{}); got != true {
		t.Fatalf("dial context lost the held-permit marker: %v", got)
	}

	// A later waiter with a different class must join the existing creation,
	// not overwrite the triggering demand's context values or start another permit.
	secondCtx := context.WithValue(context.Background(), r14OfferClassKey{}, "normal")
	secondDone := make(chan error, 1)
	go func() {
		_, err := client.offer(secondCtx)
		secondDone <- err
	}()
	time.Sleep(30 * time.Millisecond)
	if got := admissions.Load(); got != 1 {
		t.Fatalf("admission called %d times for one shared creation, want 1", got)
	}
	if got := dialer.calls.Load(); got != 1 {
		t.Fatalf("shared offer dialled %d times, want 1", got)
	}
	if got := hookCtx.Value(r14OfferClassKey{}); got != "interactive" {
		t.Fatalf("later waiter overwrote offer class with %v", got)
	}

	// Cancelling the triggering waiter only stops its wait; the shared creation
	// and the later waiter must continue.
	cancelFirst()
	select {
	case err := <-firstDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled triggering waiter returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled triggering waiter did not return")
	}
	select {
	case <-hookCtx.Done():
		t.Fatalf("triggering waiter cancellation tore down the shared offer: %v", context.Cause(hookCtx))
	case <-time.After(20 * time.Millisecond):
	}
	if hookCtx.Err() != nil {
		t.Fatalf("shared offer context ended after waiter cancellation: %v", hookCtx.Err())
	}
	select {
	case err := <-secondDone:
		t.Fatalf("second waiter returned before the creation was released: %v", err)
	default:
	}

	dialer.releaseDial()
	select {
	case err := <-secondDone:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("second waiter returned %v, want the creation error net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second waiter did not receive the shared creation result")
	}
	if got := admissions.Load(); got != 1 {
		t.Fatalf("admission called %d times for one shared creation, want 1", got)
	}
	if got := dialer.calls.Load(); got != 1 {
		t.Fatalf("shared offer dialled %d times, want 1", got)
	}
	if got := finished.Load(); got != 1 {
		t.Fatalf("admission hook finished %d times, want 1", got)
	}
}

func TestRound14Hysteria2_TriggeringDeadlineDoesNotCancelSharedOffer(t *testing.T) {
	dialer := newR14OfferDialer()
	dialer.err = net.ErrClosed
	defer dialer.releaseDial()
	var admissions atomic.Int32
	hookCtxs := make(chan context.Context, 1)
	client := &Client{
		ctx:    context.Background(),
		dialer: dialer,
		admitCreation: func(ctx context.Context, create func(context.Context) error) error {
			admissions.Add(1)
			hookCtxs <- ctx
			return create(ctx)
		},
	}
	firstBase, cancelFirst := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelFirst()
	triggerCtx := context.WithValue(firstBase, r14OfferClassKey{}, "interactive")
	triggerCtx = context.WithValue(triggerCtx, r14OfferHeldKey{}, true)
	firstDone := make(chan error, 1)
	go func() {
		_, err := client.offer(triggerCtx)
		firstDone <- err
	}()
	select {
	case <-hookCtxs:
	case <-time.After(2 * time.Second):
		t.Fatal("admission hook was not called")
	}
	select {
	case <-dialer.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("creation dial did not start")
	}
	dialCtx := <-dialer.ctxCh
	if _, hasDeadline := dialCtx.Deadline(); hasDeadline {
		t.Fatal("shared creation inherited the triggering waiter deadline")
	}
	if got := dialCtx.Value(r14OfferClassKey{}); got != "interactive" {
		t.Fatalf("dial context class = %v, want interactive", got)
	}
	if got := dialCtx.Value(r14OfferHeldKey{}); got != true {
		t.Fatalf("dial context held marker = %v, want true", got)
	}
	select {
	case err := <-firstDone:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("timed-out triggering waiter returned %v, want DeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("triggering waiter did not observe its own deadline")
	}
	select {
	case <-dialCtx.Done():
		t.Fatalf("triggering waiter deadline cancelled the shared dial: %v", context.Cause(dialCtx))
	case <-time.After(20 * time.Millisecond):
	}
	if dialCtx.Err() != nil {
		t.Fatalf("shared dial context ended after waiter deadline: %v", dialCtx.Err())
	}
	secondDone := make(chan error, 1)
	go func() {
		_, err := client.offer(context.Background())
		secondDone <- err
	}()
	time.Sleep(20 * time.Millisecond)
	if got := admissions.Load(); got != 1 {
		t.Fatalf("second waiter started a second admission: %d", got)
	}
	dialer.releaseDial()
	select {
	case err := <-secondDone:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("second waiter returned %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("second waiter did not receive the shared creation result")
	}
	if got := dialer.calls.Load(); got != 1 {
		t.Fatalf("shared offer dialled %d times, want 1", got)
	}
}
