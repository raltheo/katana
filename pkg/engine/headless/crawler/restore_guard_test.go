package crawler

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// restoreFixture renders its buttons asynchronously, like a SPA. Each button
// replaces the page content, so every sibling needs a real restore.
func restoreFixture(t *testing.T, renderDelay time.Duration) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>Restore fixture</title></head>
<body><main id="app">loading</main>
<script>
setTimeout(() => {
  const names = ["alpha", "bravo", "charlie", "delta", "echo"];
  document.querySelector('#app').innerHTML = names.map(n =>
    '<button class="branch" data-testid="' + n + '" onclick="' +
    "(new Image()).src='/hit/" + n + "';" +
    "document.querySelector('#app').innerHTML='<p>Branch " + n + "</p>';" +
    '">Open ' + n + '</button>').join('');
}, %d);
</script></body></html>`, renderDelay.Milliseconds())
	})
	mux.HandleFunc("/hit/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[strings.TrimPrefix(r.URL.Path, "/hit/")]++
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server, func() []string {
		mu.Lock()
		defer mu.Unlock()
		names := make([]string, 0, len(hits))
		for name := range hits {
			names = append(names, name)
		}
		sort.Strings(names)
		return names
	}
}

func crawlRestoreFixture(t *testing.T, renderDelay time.Duration) ([]string, time.Duration) {
	t.Helper()
	server, hits := restoreFixture(t, renderDelay)
	crawler, err := New(Options{
		MaxBrowsers:             1,
		MaxDepth:                1,
		MaxActionDepth:          2,
		MaxActionsPerState:      20,
		MaxActionsPerCrawl:      20,
		MaxFailureCount:         10,
		ContinueOnActionFailure: true,
		ActionPreflightTimeout:  2 * time.Second,
		ActionSignalTimeout:     500 * time.Millisecond,
		ActionQuietPeriod:       100 * time.Millisecond,
		PageMaxTimeout:          5 * time.Second,
		PageLoadStrategy:        "heuristic",
		NoSandbox:               true,
		Logger:                  slog.Default(),
		ScopeValidator: func(rawURL string) bool {
			return strings.HasPrefix(rawURL, server.URL)
		},
	})
	require.NoError(t, err)
	start := time.Now()
	require.NoError(t, crawler.Crawl(server.URL))
	elapsed := time.Since(start)
	crawler.Close()
	// Image beacons are fire-and-forget: give the server a moment.
	time.Sleep(300 * time.Millisecond)
	return hits(), elapsed
}

// Restores must wait for content rendered asynchronously after load: an
// early, half-rendered page must never be accepted as the restored state.
func TestRestoreWaitsForSlowAsynchronousRender(t *testing.T) {
	skipIfNoCrawlerBrowser(t)
	hits, _ := crawlRestoreFixture(t, 1500*time.Millisecond)
	require.Equal(t, []string{"alpha", "bravo", "charlie", "delta", "echo"}, hits)
}

// hydrationFixture serves server-rendered buttons whose handlers are only
// attached after hydrationDelay, like a Next.js page before hydration. A
// restore that clicks too early would record a silent no-op.
func hydrationFixture(t *testing.T, hydrationDelay time.Duration) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]int{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><head><title>SSR fixture</title></head>
<body><main id="app">
<button class="branch" data-testid="alpha">Open alpha</button>
<button class="branch" data-testid="bravo">Open bravo</button>
<button class="branch" data-testid="charlie">Open charlie</button>
</main>
<script>
window.addEventListener('load', () => setTimeout(() => {
  document.querySelectorAll('.branch').forEach((button) => {
    button.addEventListener('click', () => {
      const name = button.dataset.testid;
      (new Image()).src = '/hit/' + name;
      document.querySelector('#app').innerHTML = '<p>Branch ' + name + '</p>';
    });
  });
}, %d));
</script></body></html>`, hydrationDelay.Milliseconds())
	})
	mux.HandleFunc("/hit/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[strings.TrimPrefix(r.URL.Path, "/hit/")]++
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server, func() []string {
		mu.Lock()
		defer mu.Unlock()
		names := make([]string, 0, len(hits))
		for name := range hits {
			names = append(names, name)
		}
		sort.Strings(names)
		return names
	}
}

func TestRestoreDoesNotClickBeforeTypicalHydration(t *testing.T) {
	skipIfNoCrawlerBrowser(t)
	{
		server, hits := hydrationFixture(t, 800*time.Millisecond)
		crawler, err := New(Options{
			MaxBrowsers:             1,
			MaxDepth:                1,
			MaxActionDepth:          2,
			MaxActionsPerState:      20,
			MaxActionsPerCrawl:      20,
			MaxFailureCount:         10,
			ContinueOnActionFailure: true,
			ActionPreflightTimeout:  2 * time.Second,
			ActionSignalTimeout:     500 * time.Millisecond,
			ActionQuietPeriod:       100 * time.Millisecond,
			PageMaxTimeout:          5 * time.Second,
			PageLoadStrategy:        "heuristic",
			NoSandbox:               true,
			Logger:                  slog.Default(),
			ScopeValidator: func(rawURL string) bool {
				return strings.HasPrefix(rawURL, server.URL)
			},
		})
		require.NoError(t, err)
		require.NoError(t, crawler.Crawl(server.URL))
		crawler.Close()
		time.Sleep(300 * time.Millisecond)
		require.Equal(t, []string{"alpha", "bravo", "charlie"}, hits())
	}
}
