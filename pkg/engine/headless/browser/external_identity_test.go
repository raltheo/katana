package browser

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/stretchr/testify/require"
)

// An authenticated crawl attaches Katana to the Chrome the user logged in
// with (-cwu). rod emulates a "laptop" on every page it creates, including a
// Mac Chrome/114 User-Agent and Accept-Language "en". archives.grandest.fr
// binds its session to the User-Agent: the first page Katana loaded with the
// fake identity replaced the session cookie and logged the user out.

type seenHeaders struct {
	UserAgent      string
	AcceptLanguage string
	ClientHints    string
	Platform       string
}

func startHeaderEcho(t *testing.T) (string, func(path string) seenHeaders) {
	t.Helper()
	var mu sync.Mutex
	seen := map[string]seenHeaders{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/favicon.ico" {
			mu.Lock()
			seen[r.URL.Path] = seenHeaders{
				UserAgent:      r.Header.Get("User-Agent"),
				AcceptLanguage: r.Header.Get("Accept-Language"),
				ClientHints:    r.Header.Get("Sec-CH-UA"),
				Platform:       r.Header.Get("Sec-CH-UA-Platform"),
			}
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><html><body><a href="/next">next</a></body></html>`))
	}))
	t.Cleanup(server.Close)
	return server.URL, func(path string) seenHeaders {
		mu.Lock()
		defer mu.Unlock()
		return seen[path]
	}
}

func launchExternalChrome(t *testing.T) string {
	t.Helper()
	skipIfNoBrowser(t)
	chrome := launcher.New().Headless(true).NoSandbox(true)
	controlURL, err := chrome.Launch()
	require.NoError(t, err)
	t.Cleanup(chrome.Kill)
	return controlURL
}

// referenceHeaders loads a page in the external Chrome without any rod
// emulation: what the user's own tabs send.
func referenceHeaders(t *testing.T, controlURL, url string) (map[string]any, *rod.Browser) {
	t.Helper()
	browser := rod.New().ControlURL(controlURL).NoDefaultDevice()
	require.NoError(t, browser.Connect())
	page, err := browser.Page(proto.TargetCreateTarget{URL: url})
	require.NoError(t, err)
	require.NoError(t, page.WaitLoad())
	value, err := page.Eval(`() => ({ua: navigator.userAgent, lang: navigator.language})`)
	require.NoError(t, err)
	var nav map[string]any
	require.NoError(t, json.Unmarshal([]byte(value.Value.JSON("", "")), &nav))
	require.NoError(t, page.Close())
	return nav, browser
}

func TestExternalChromePagesKeepTheBrowserIdentity(t *testing.T) {
	controlURL := launchExternalChrome(t)
	base, seen := startHeaderEcho(t)

	referenceNav, _ := referenceHeaders(t, controlURL, base+"/reference")
	reference := seen("/reference")
	require.NotEmpty(t, reference.UserAgent)

	l, err := NewLauncher(LauncherOptions{
		MaxBrowsers:    1,
		NoSandbox:      true,
		ChromeWSUrl:    controlURL,
		NoIncognito:    true,
		ScopeValidator: func(string) bool { return true },
	})
	require.NoError(t, err)
	defer l.Close()
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	require.NoError(t, page.Navigate(base+"/katana"))
	require.NoError(t, page.WaitLoad())

	got := seen("/katana")
	require.Equal(t, reference.UserAgent, got.UserAgent, "Katana must not send another User-Agent than the logged-in browser")
	require.Equal(t, reference.AcceptLanguage, got.AcceptLanguage)
	require.Equal(t, reference.ClientHints, got.ClientHints)
	require.Equal(t, reference.Platform, got.Platform)
	require.NotContains(t, got.UserAgent, "Chrome/114.0.0.0")

	nav, err := page.Eval(`() => ({ua: navigator.userAgent, lang: navigator.language, width: window.innerWidth, height: window.innerHeight})`)
	require.NoError(t, err)
	require.Equal(t, referenceNav["ua"], nav.Value.Get("ua").Str(), "JavaScript sees the same identity")
	require.Equal(t, referenceNav["lang"], nav.Value.Get("lang").Str())
	// The emulated screen is unchanged: action visibility and scrolling
	// behave exactly as before.
	require.Equal(t, 1280, nav.Value.Get("width").Int())
	require.Equal(t, 800, nav.Value.Get("height").Int())

	// Pages opened later (navigation, captured tabs) keep the identity too.
	require.NoError(t, page.Navigate(base+"/next"))
	require.NoError(t, page.WaitLoad())
	require.Eventually(t, func() bool { return seen("/next").UserAgent != "" }, 5*time.Second, 50*time.Millisecond)
	require.Equal(t, reference.UserAgent, seen("/next").UserAgent)
	l.PutBrowserToPool(page)
}

func TestLaunchedChromeKeepsTheEmulatedLaptop(t *testing.T) {
	// Without -cwu Katana owns its browser: nothing changes there.
	skipIfNoBrowser(t)
	base, seen := startHeaderEcho(t)
	l, err := NewLauncher(LauncherOptions{MaxBrowsers: 1, NoSandbox: true, ScopeValidator: func(string) bool { return true }})
	require.NoError(t, err)
	defer l.Close()
	page, err := l.GetPageFromPool()
	require.NoError(t, err)
	require.NoError(t, page.Navigate(base+"/own"))
	require.NoError(t, page.WaitLoad())
	require.Contains(t, seen("/own").UserAgent, "Chrome/114.0.0.0")
	require.Equal(t, "en", seen("/own").AcceptLanguage)
	width, err := page.Eval(`() => window.innerWidth`)
	require.NoError(t, err)
	require.Equal(t, 1280, width.Value.Int())
	l.PutBrowserToPool(page)
}
