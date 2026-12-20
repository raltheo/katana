package browser

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/output"
	"github.com/stretchr/testify/require"
)

type hitCounter struct {
	mu   sync.Mutex
	hits map[string]int
}

func (h *hitCounter) get(path string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hits[path]
}

func blockFixture(t *testing.T) (*httptest.Server, *hitCounter) {
	t.Helper()
	counter := &hitCounter{hits: map[string]int{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counter.mu.Lock()
		counter.hits[r.URL.Path]++
		counter.mu.Unlock()
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<!doctype html><html><body><p id="state">waiting</p>
<script src="/tracker.js"></script>
<script src="/app.js"></script>
<img src="/pixel.gif?uid=1">
</body></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`document.getElementById('state').textContent = 'app ran'; fetch('/api/data');`))
		case "/tracker.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`fetch('/collect');`))
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(server.Close)
	return server, counter
}

func loadWithBlockList(t *testing.T, patterns []string) (*hitCounter, string, []string) {
	t.Helper()
	server, counter := blockFixture(t)
	var mu sync.Mutex
	var captured []string
	l, err := NewLauncher(LauncherOptions{
		MaxBrowsers:      1,
		PageLoadStrategy: "load",
		NoSandbox:        true,
		BlockURLPatterns: patterns,
		RequestCallback: func(result *output.Result) {
			mu.Lock()
			captured = append(captured, result.Request.URL)
			mu.Unlock()
		},
	})
	require.NoError(t, err)
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	defer func() {
		l.PutBrowserToPool(page)
		l.Close()
	}()
	require.NoError(t, page.Navigate(server.URL+"/"))
	require.NoError(t, page.WaitLoad())
	require.Eventually(t, func() bool { return counter.get("/api/data") == 1 }, 5*time.Second, 50*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	state, err := page.Eval(`() => document.getElementById('state').textContent`)
	require.NoError(t, err)
	mu.Lock()
	defer mu.Unlock()
	return counter, state.Value.Str(), append([]string(nil), captured...)
}

func TestBlockURLPatternsStopRequestsBeforeTheNetwork(t *testing.T) {
	skipIfNoBrowser(t)
	counter, state, captured := loadWithBlockList(t, []string{"*/tracker.js*", " *://*/pixel.gif?* ", "*/tracker.js*", ""})

	require.Equal(t, "app ran", state, "the page itself keeps working")
	require.Equal(t, 1, counter.get("/"))
	require.Equal(t, 1, counter.get("/app.js"))
	require.Equal(t, 1, counter.get("/api/data"))
	require.Zero(t, counter.get("/tracker.js"), "blocked before reaching the server")
	require.Zero(t, counter.get("/pixel.gif"))
	require.Zero(t, counter.get("/collect"), "a blocked script never runs")
	joined := strings.Join(captured, " ")
	require.Contains(t, joined, "/app.js")
	require.NotContains(t, joined, "/tracker.js")
}

func TestNoBlockListKeepsHistoricalBehaviour(t *testing.T) {
	skipIfNoBrowser(t)
	for name, patterns := range map[string][]string{
		"none":          nil,
		"empty strings": {"", "  "},
		"catch-all":     {"*"},
	} {
		t.Run(name, func(t *testing.T) {
			counter, state, captured := loadWithBlockList(t, patterns)
			require.Equal(t, "app ran", state)
			require.Equal(t, 1, counter.get("/tracker.js"))
			require.Equal(t, 1, counter.get("/pixel.gif"))
			require.Equal(t, 1, counter.get("/collect"))
			require.Contains(t, strings.Join(captured, " "), "/tracker.js")
		})
	}
}
