package proxy

import (
	"bytes"
	"errors"
	"io"
	"sync"
)

// bodyBufferCopyFactor charges each buffered body above its own size so
// the extra copy DLP processing and pre/post hooks may retain while
// transforming it is budgeted too.
const bodyBufferCopyFactor = 2

// maxAggregateBufferedBytes caps the total buffered body memory the proxy
// holds in flight across LLM and declared-service routes. A single worst-case
// request (request + forwarded copy + response, each at the per-body cap)
// fits; two concurrent worst-case requests do not.
const maxAggregateBufferedBytes = 8 * maxBufferedBodyBytes

// errBufferBudgetExceeded reports that buffering a body would exceed the
// proxy's shared in-flight buffer budget.
var errBufferBudgetExceeded = errors.New("proxy buffer budget exceeded")

// bodyBudget tracks buffered body bytes charged across all in-flight requests.
type bodyBudget struct {
	mu    sync.Mutex
	limit int64
	used  int64
}

func newBodyBudget(limit int64) *bodyBudget {
	return &bodyBudget{limit: limit}
}

// begin starts a lease whose charges are released together when the request
// that owns it finishes.
func (b *bodyBudget) begin() *budgetLease {
	return &budgetLease{budget: b}
}

// budgetLease charges one in-flight request's buffered bodies to the shared
// budget. A nil budget admits everything (proxy not configured with one).
type budgetLease struct {
	budget *bodyBudget
	held   int64
}

// acquire reserves room for n buffered bytes (charged with the copy factor).
func (l *budgetLease) acquire(n int64) bool {
	if l == nil || l.budget == nil || n <= 0 {
		return true
	}
	cost := n * bodyBufferCopyFactor
	l.budget.mu.Lock()
	defer l.budget.mu.Unlock()
	if l.budget.used+cost > l.budget.limit {
		return false
	}
	l.budget.used += cost
	l.held += cost
	return true
}

// releaseAll returns every byte this lease charged.
func (l *budgetLease) releaseAll() {
	if l == nil || l.budget == nil {
		return
	}
	l.budget.mu.Lock()
	l.budget.used -= l.held
	l.held = 0
	l.budget.mu.Unlock()
}

// readLimited reads r up to maxBufferedBodyBytes, charging the shared budget
// as chunks arrive so an over-budget body is refused before it is buffered
// whole. It returns errBodyTooLarge past the per-body cap and
// errBufferBudgetExceeded when the aggregate budget cannot admit the body.
func (l *budgetLease) readLimited(r io.Reader) ([]byte, error) {
	var buf bytes.Buffer
	chunk := make([]byte, 32<<10)
	for {
		n, err := r.Read(chunk)
		if n > 0 {
			if int64(buf.Len()+n) > maxBufferedBodyBytes {
				return nil, errBodyTooLarge
			}
			if !l.acquire(int64(n)) {
				return nil, errBufferBudgetExceeded
			}
			buf.Write(chunk[:n])
		}
		if err == io.EOF {
			return buf.Bytes(), nil
		}
		if err != nil {
			return nil, err
		}
	}
}
