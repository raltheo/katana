package crawler

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/graph"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func linkAction(originID string, attributes map[string]string, text string) *types.Action {
	return &types.Action{
		OriginID: originID,
		Type:     types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TagName:     "A",
			Visible:     true,
			TextContent: text,
			Attributes:  attributes,
		},
	}
}

func TestLinkNavigationKeyIsSharedAcrossPagesAndStrict(t *testing.T) {
	crawlGraph := graph.NewCrawlGraph()
	for id, rawURL := range map[string]string{
		"home":    "https://shop.test/",
		"product": "https://shop.test/products/42?ref=home#reviews",
		"other":   "https://other.test/",
		"deep":    "https://shop.test/a/b/",
	} {
		require.NoError(t, crawlGraph.AddPageState(types.PageState{UniqueID: id, URL: rawURL, StrippedDOM: id}))
	}
	c := &Crawler{crawlGraph: crawlGraph}
	key := func(origin string, attributes map[string]string, text string) (string, string) {
		return c.linkNavigationKey(linkAction(origin, attributes, text))
	}

	homeKey, homeURL := key("home", map[string]string{"href": "/docs"}, "Docs")
	productKey, productURL := key("product", map[string]string{"href": "/docs"}, "Docs")
	require.Regexp(t, actionCoverageKeyPattern, homeKey)
	require.Equal(t, homeKey, productKey, "the same header link on two pages is one navigation")
	require.Equal(t, "https://shop.test/docs", homeURL)
	require.Equal(t, homeURL, productURL)

	absoluteKey, _ := key("home", map[string]string{"href": "https://shop.test/docs"}, "Docs")
	require.NotEqual(t, homeKey, absoluteKey, "raw href is part of the control identity")

	otherHostKey, otherHostURL := key("other", map[string]string{"href": "/docs"}, "Docs")
	require.NotEqual(t, homeKey, otherHostKey)
	require.Equal(t, "https://other.test/docs", otherHostURL)

	renamedKey, _ := key("product", map[string]string{"href": "/docs"}, "Documentation")
	require.NotEqual(t, homeKey, renamedKey, "different visible control")

	// Page-relative hrefs resolve per page: different destinations.
	relativeHome, relativeHomeURL := key("home", map[string]string{"href": "next"}, "Next")
	relativeDeep, relativeDeepURL := key("deep", map[string]string{"href": "next"}, "Next")
	require.Equal(t, "https://shop.test/next", relativeHomeURL)
	require.Equal(t, "https://shop.test/a/b/next", relativeDeepURL)
	require.NotEqual(t, relativeHome, relativeDeep)

	// Iframe links resolve against their own document.
	framed := linkAction("home", map[string]string{"href": "login"}, "Login")
	framed.Element.DocumentURL = "https://shop.test/embed/widget"
	_, framedURL := c.linkNavigationKey(framed)
	require.Equal(t, "https://shop.test/embed/login", framedURL)

	// The fragment of the destination is kept in its identity.
	fragmentKey, fragmentURL := key("home", map[string]string{"href": "/docs#install"}, "Docs")
	require.Equal(t, "https://shop.test/docs#install", fragmentURL)
	require.NotEqual(t, homeKey, fragmentKey)

	for name, testCase := range map[string]struct {
		origin     string
		attributes map[string]string
	}{
		"fragment only":         {"product", map[string]string{"href": "#specs"}},
		"same page":             {"product", map[string]string{"href": "/products/42?ref=home"}},
		"same page fragment":    {"product", map[string]string{"href": "/products/42?ref=home#top"}},
		"javascript scheme":     {"home", map[string]string{"href": "javascript:addToCart(42)"}},
		"mailto":                {"home", map[string]string{"href": "mailto:help@shop.test"}},
		"tel":                   {"home", map[string]string{"href": "tel:+33100000000"}},
		"download":              {"home", map[string]string{"href": "/invoice.pdf", "download": ""}},
		"inline onclick":        {"home", map[string]string{"href": "/cart/add?id=42", "onclick": "track(42)"}},
		"no href":               {"home", map[string]string{"role": "button"}},
		"empty href":            {"home", map[string]string{"href": "  "}},
		"unknown origin state":  {"missing", map[string]string{"href": "/docs"}},
		"protocol relative bad": {"home", map[string]string{"href": "http://[::1"}},
	} {
		got, gotURL := key(testCase.origin, testCase.attributes, "Control")
		require.Empty(t, got, name)
		require.Empty(t, gotURL, name)
	}

	button := linkAction("home", map[string]string{"href": "/docs"}, "Docs")
	button.Element.TagName = "BUTTON"
	got, _ := c.linkNavigationKey(button)
	require.Empty(t, got, "only anchors")

	hidden := linkAction("home", map[string]string{"href": "/docs"}, "Docs")
	hidden.Element.Visible = false
	got, _ = c.linkNavigationKey(hidden)
	require.Empty(t, got, "no identity for hidden controls")

	hover := linkAction("home", map[string]string{"href": "/docs"}, "Docs")
	hover.Type = types.ActionTypeRightClick
	got, _ = c.linkNavigationKey(hover)
	require.Empty(t, got, "only left clicks")

	got, _ = c.linkNavigationKey(nil)
	require.Empty(t, got)
	got, _ = (&Crawler{}).linkNavigationKey(linkAction("home", map[string]string{"href": "/docs"}, "Docs"))
	require.Empty(t, got)
}

func TestLoadKeyFileIsStrict(t *testing.T) {
	directory := t.TempDir()
	valid := strings.Repeat("ab", 32)
	path := filepath.Join(directory, "links.jsonl")
	require.NoError(t, os.WriteFile(path, []byte(
		"\n"+`{"navigation_key":"`+strings.ToUpper(valid)+`","seeds":3}`+"\n"+valid+"\n",
	), 0600))
	keys, err := loadKeyFile(path, "navigation_key")
	require.NoError(t, err)
	require.Equal(t, map[string]struct{}{valid: {}}, keys)

	keys, err = loadKeyFile("", "navigation_key")
	require.NoError(t, err)
	require.Empty(t, keys)

	for name, content := range map[string]string{
		"wrong field": `{"coverage_key":"` + valid + `"}`,
		"bad json":    `{"navigation_key":`,
		"short key":   `{"navigation_key":"abcd"}`,
	} {
		bad := filepath.Join(directory, strings.ReplaceAll(name, " ", "-")+".jsonl")
		require.NoError(t, os.WriteFile(bad, []byte(content+"\n"), 0600))
		_, err := loadKeyFile(bad, "navigation_key")
		require.Error(t, err, name)
	}
	_, err = loadKeyFile(filepath.Join(directory, "missing.jsonl"), "navigation_key")
	require.Error(t, err)
}

func readJournal(t *testing.T, path string) []actionJournalEvent {
	t.Helper()
	file, err := os.Open(path)
	require.NoError(t, err)
	defer file.Close()
	var events []actionJournalEvent
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		var event actionJournalEvent
		require.NoError(t, json.Unmarshal(scanner.Bytes(), &event))
		events = append(events, event)
	}
	require.NoError(t, scanner.Err())
	return events
}

func TestConfirmedLinkNavigationIsSkippedOnAnotherPage(t *testing.T) {
	skipIfNoCrawlerBrowser(t)
	page := func(title string, unique string) string {
		return fmt.Sprintf(`<!doctype html><html><head><title>%s</title></head><body>
<nav><a href="/docs">Docs</a></nav>
<main><a href="%s">Unique %s</a>
<button type="button" onclick="document.querySelector('main').append(' opened')">Open panel</button></main>
</body></html>`, title, unique, title)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, page("Home", "/from-home"))
		case "/pricing":
			_, _ = fmt.Fprint(w, page("Pricing", "/from-pricing"))
		default:
			_, _ = fmt.Fprintf(w, `<!doctype html><html><body><p>%s</p></body></html>`, r.URL.Path)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	crawl := func(seed string, journal string, linkDedupFile string) []actionJournalEvent {
		crawler, err := New(Options{
			MaxBrowsers:        1,
			MaxDepth:           1,
			MaxActionDepth:     1,
			MaxActionsPerState: 10,
			MaxActionsPerCrawl: 10,
			MaxFailureCount:    5,
			ActionLogFile:      journal,
			LinkDedupFile:      linkDedupFile,
			PageMaxTimeout:     3 * time.Second,
			PageLoadStrategy:   "load",
			NoSandbox:          true,
			Logger:             slog.Default(),
			ScopeValidator: func(rawURL string) bool {
				return strings.HasPrefix(rawURL, server.URL)
			},
		})
		require.NoError(t, err)
		require.NoError(t, crawler.Crawl(seed))
		crawler.Close()
		return readJournal(t, journal)
	}

	results := func(events []actionJournalEvent) map[string]string {
		out := map[string]string{}
		for _, event := range events {
			if event.Stage != "attempt" || event.ActionType != types.ActionTypeLeftClick || event.Element == nil {
				continue
			}
			// Actions of states opened by "Open panel" sit beyond the depth
			// limit; only the seed page's own controls are compared.
			if event.Result == "started" || event.Depth != 1 {
				continue
			}
			out[strings.TrimSpace(event.Element.Text)] = event.Result
		}
		return out
	}

	directory := t.TempDir()
	first := crawl(server.URL+"/", filepath.Join(directory, "first.jsonl"), "")
	docsKey := ""
	for _, event := range first {
		if event.Stage == "attempt" && event.Result == "success" && event.Element != nil &&
			strings.TrimSpace(event.Element.Text) == "Docs" {
			docsKey = event.NavigationKey
			require.Equal(t, server.URL+"/docs", event.NavigationURL)
			require.Equal(t, event.NavigationURL, event.AfterURL)
		}
		if event.Element != nil && strings.TrimSpace(event.Element.Text) == "Open panel" {
			require.Empty(t, event.NavigationKey, "buttons never get a navigation key")
		}
	}
	require.Regexp(t, actionCoverageKeyPattern, docsKey)
	require.Equal(t, "success", results(first)["Docs"])

	// Without a dedup file the second page behaves exactly as before.
	baseline := results(crawl(server.URL+"/pricing", filepath.Join(directory, "baseline.jsonl"), ""))
	require.Equal(t, "success", baseline["Docs"])
	require.Equal(t, "success", baseline["Unique Pricing"])
	require.Equal(t, "success", baseline["Open panel"])

	dedupFile := filepath.Join(directory, "confirmed-links.jsonl")
	require.NoError(t, os.WriteFile(dedupFile, []byte(`{"navigation_key":"`+docsKey+`"}`+"\n"), 0600))
	second := crawl(server.URL+"/pricing", filepath.Join(directory, "second.jsonl"), dedupFile)
	got := results(second)
	require.Equal(t, "deduplicated", got["Docs"])
	require.Equal(t, "success", got["Unique Pricing"], "other links are still clicked")
	require.Equal(t, "success", got["Open panel"], "non-link actions are untouched")
	for _, event := range second {
		if event.Result == "deduplicated" {
			require.Equal(t, docsKey, event.NavigationKey)
			require.Equal(t, server.URL+"/docs", event.NavigationURL)
		}
	}
}
