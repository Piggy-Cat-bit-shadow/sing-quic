package hysteria2

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/sagernet/sing-quic/hysteria2/internal/protocol"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// A server with ignore_client_bandwidth and a non-zero receive rate masquerades
// an auth request that did not report Rx. That rejection must not leave the
// connection marked authenticated: otherwise a second /auth request (or a TCP
// request stream) is accepted without passing the check that just rejected it.
func TestHysteria2RejectedAuthDoesNotMarkConnectionAuthenticated(t *testing.T) {
	masquerades := 0
	service := &Service[int]{
		logger:                logger.NOP(),
		userMap:               map[string]int{"password": 1},
		receiveBPS:            1 << 20,
		ignoreClientBandwidth: true,
		masqueradeHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			masquerades++
			w.WriteHeader(http.StatusNotFound)
		}),
	}
	session := &serverSession[int]{Service: service, connDone: make(chan struct{})}
	request := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "https://hysteria/auth", nil)
		protocol.AuthRequestToHeader(req.Header, protocol.AuthRequest{Auth: "password", Rx: 0})
		recorder := httptest.NewRecorder()
		session.ServeHTTP(recorder, req)
		return recorder
	}

	first := request()
	require.Equal(t, http.StatusNotFound, first.Code, "first request is intentionally masqueraded")
	require.Equal(t, 1, masquerades)
	require.False(t, session.authenticated,
		"a rejected auth request must not commit the authenticated state")

	second := request()
	require.Equal(t, http.StatusNotFound, second.Code,
		"a second auth request must be rejected the same way, not accepted via stale state")
	require.Equal(t, 2, masquerades)
	require.NotEqual(t, protocol.StatusAuthOK, second.Code)
}

// UpdateUsers may be called while another connection is authenticating. The
// auth lookup must use one coherent snapshot, not race a plain map field replace.
func TestHysteria2UpdateUsersConcurrentWithAuthLookup(t *testing.T) {
	service := &Service[int]{
		logger:     logger.NOP(),
		userMap:    map[string]int{"initial": 1},
		receiveBPS: 0,
		masqueradeHandler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}),
	}
	session := &serverSession[int]{Service: service, connDone: make(chan struct{})}
	var wg sync.WaitGroup
	stop := make(chan struct{})
	started := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		close(started)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			service.UpdateUsers([]int{i}, []string{"password"})
		}
	}()
	<-started
	for i := 0; i < 2000; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://hysteria/auth", nil)
		protocol.AuthRequestToHeader(req.Header, protocol.AuthRequest{Auth: "missing", Rx: 1})
		session.ServeHTTP(httptest.NewRecorder(), req)
	}
	close(stop)
	wg.Wait()
}
