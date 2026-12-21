package crawler

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func TestSeedPageKey(t *testing.T) {
	for raw, want := range map[string]string{
		"https://Shop.TEST/a?b=1#frag": "https://shop.test/a?b=1#frag",
		"HTTP://shop.test":             "http://shop.test/",
		"  https://shop.test/x  ":      "https://shop.test/x",
		"https://shop.test/a?B=1":      "https://shop.test/a?B=1",
		"https://shop.test/A":          "https://shop.test/A",
		"ftp://shop.test/a":            "",
		"/relative":                    "",
		"about:blank":                  "",
		"javascript:alert(1)":          "",
		"http://[::1":                  "",
		"":                             "",
	} {
		require.Equal(t, want, seedPageKey(raw), raw)
	}
	require.NotEqual(t, seedPageKey("https://shop.test/a?x=1"), seedPageKey("https://shop.test/a?x=2"),
		"the query is part of the page")
	require.NotEqual(t, seedPageKey("https://shop.test/app"), seedPageKey("https://shop.test/app#/settings"),
		"a hash route is another screen")
}

func TestLoadSeedPagesIgnoresUnusableLines(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "seed-pages.txt")
	require.NoError(t, os.WriteFile(path, []byte(
		"https://shop.test/a\n\n not a url\nmailto:x@shop.test\nhttps://SHOP.test/b\n",
	), 0600))
	pages, err := loadSeedPages(path)
	require.NoError(t, err)
	require.Equal(t, map[string]struct{}{
		"https://shop.test/a": {},
		"https://shop.test/b": {},
	}, pages)

	pages, err = loadSeedPages("")
	require.NoError(t, err)
	require.Empty(t, pages)

	_, err = loadSeedPages(filepath.Join(directory, "missing.txt"))
	require.Error(t, err, "a missing list is an error, not a silent no-op")
}

func TestDelegatedToSeedRequiresEveryCondition(t *testing.T) {
	newDocument := false
	sameDocument := true
	link := &types.Action{Type: types.ActionTypeLeftClick}
	c := &Crawler{
		seedURL: "https://shop.test/",
		seedPages: map[string]struct{}{
			"https://shop.test/":     {},
			"https://shop.test/docs": {},
		},
	}
	require.True(t, c.delegatedToSeed(link, "key", &newDocument, "https://shop.test/docs"))
	require.True(t, c.delegatedToSeed(link, "key", &newDocument, "https://SHOP.test/docs"),
		"host case does not change the page")

	for name, delegated := range map[string]bool{
		"not a link":       c.delegatedToSeed(link, "", &newDocument, "https://shop.test/docs"),
		"same document":    c.delegatedToSeed(link, "key", &sameDocument, "https://shop.test/docs"),
		"unknown document": c.delegatedToSeed(link, "key", nil, "https://shop.test/docs"),
		"unlisted page":    c.delegatedToSeed(link, "key", &newDocument, "https://shop.test/pricing"),
		"other query":      c.delegatedToSeed(link, "key", &newDocument, "https://shop.test/docs?v=2"),
		"hash route":       c.delegatedToSeed(link, "key", &newDocument, "https://shop.test/docs#/settings"),
		"own seed page":    c.delegatedToSeed(link, "key", &newDocument, "https://shop.test/"),
		"nil action":       c.delegatedToSeed(nil, "key", &newDocument, "https://shop.test/docs"),
		"form": c.delegatedToSeed(&types.Action{Type: types.ActionTypeFillForm},
			"key", &newDocument, "https://shop.test/docs"),
		"no list": (&Crawler{seedURL: "https://shop.test/"}).delegatedToSeed(
			link, "key", &newDocument, "https://shop.test/docs"),
	} {
		require.False(t, delegated, name)
	}
}

func TestLinkToSeparateSeedIsRecordedButNotExplored(t *testing.T) {
	skipIfNoCrawlerBrowser(t)
	child := func(name string) string {
		return fmt.Sprintf(`<!doctype html><html><body><h1>%s</h1>
<button type="button" onclick="document.body.append(' clicked')">Child %s</button>
</body></html>`, name, name)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, `<!doctype html><html><body>
<nav>
<a href="/listed">Listed</a>
<a href="/old">Old</a>
<a href="/unlisted">Unlisted</a>
<a href="/listed" id="menu">Menu</a>
<ul id="submenu" hidden><li>Sub</li></ul>
</nav>
<button type="button" onclick="location.href='/by-button'">Go</button>
<button type="button" onclick="document.getElementById('panel').hidden = false">Open panel</button>
<div id="panel" hidden>Panel</div>
<script>
document.getElementById('menu').addEventListener('click', function (event) {
  event.preventDefault();
  document.getElementById('submenu').hidden = false;
  document.body.dataset.menu = 'open';
});
</script>
</body></html>`)
		case "/old":
			http.Redirect(w, r, "/listed", http.StatusFound)
		case "/listed", "/unlisted", "/by-button":
			_, _ = fmt.Fprint(w, child(strings.TrimPrefix(r.URL.Path, "/")))
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	crawl := func(journal string, seedPagesFile string) []actionJournalEvent {
		crawler, err := New(Options{
			MaxBrowsers:        1,
			MaxDepth:           3,
			MaxActionDepth:     3,
			MaxActionsPerState: 20,
			MaxActionsPerCrawl: 40,
			MaxFailureCount:    5,
			ActionLogFile:      journal,
			SeedPagesFile:      seedPagesFile,
			PageMaxTimeout:     3 * time.Second,
			PageLoadStrategy:   "load",
			NoSandbox:          true,
			Logger:             slog.Default(),
			ScopeValidator: func(rawURL string) bool {
				return strings.HasPrefix(rawURL, server.URL)
			},
		})
		require.NoError(t, err)
		require.NoError(t, crawler.Crawl(server.URL+"/"))
		crawler.Close()
		return readJournal(t, journal)
	}
	clicked := func(events []actionJournalEvent, text string) bool {
		for _, event := range events {
			if event.Stage == "attempt" && event.Result == "success" && event.Element != nil &&
				strings.TrimSpace(event.Element.Text) == text {
				return true
			}
		}
		return false
	}
	linkOutcome := func(events []actionJournalEvent, text string) actionJournalEvent {
		for _, event := range events {
			if event.Stage == "attempt" && event.Result == "success" && event.Element != nil &&
				strings.TrimSpace(event.Element.Text) == text {
				return event
			}
		}
		t.Fatalf("no successful click on %q", text)
		return actionJournalEvent{}
	}
	clicks := func(events []actionJournalEvent, text string, result string) int {
		count := 0
		for _, event := range events {
			if event.Stage == "attempt" && event.Result == result && event.Element != nil &&
				strings.TrimSpace(event.Element.Text) == text {
				count++
			}
		}
		return count
	}
	followedAgain := func(events []actionJournalEvent, text string) int {
		count := 0
		for _, event := range events {
			if event.Stage == "attempt" && event.Result == "deduplicated" && event.Element != nil &&
				strings.TrimSpace(event.Element.Text) == text && event.Reason == followedSeedLinkReason {
				count++
			}
		}
		return count
	}
	delegated := func(events []actionJournalEvent) []string {
		var out []string
		for _, event := range events {
			if event.Stage == "state" && event.Result == "delegated" {
				out = append(out, event.AfterURL)
			}
		}
		return out
	}

	directory := t.TempDir()

	// Without a list nothing changes: every child page is explored, and
	// link clicks only gain the same_document fact.
	baseline := crawl(filepath.Join(directory, "baseline.jsonl"), "")
	require.Empty(t, delegated(baseline))
	for _, text := range []string{"Child listed", "Child unlisted", "Child by-button"} {
		require.True(t, clicked(baseline, text), text)
	}
	listed := linkOutcome(baseline, "Listed")
	require.NotNil(t, listed.SameDocument)
	require.False(t, *listed.SameDocument, "a page load replaces the document")
	menu := linkOutcome(baseline, "Menu")
	require.NotNil(t, menu.SameDocument)
	require.True(t, *menu.SameDocument, "a script-handled link keeps the document")
	require.Equal(t, server.URL+"/", menu.AfterURL)
	button := linkOutcome(baseline, "Go")
	require.Nil(t, button.SameDocument, "only plain link clicks are checked")
	require.GreaterOrEqual(t, clicks(baseline, "Listed", "success"), 2,
		"without a list the header link is clicked again from the opened panel state")
	require.Zero(t, followedAgain(baseline, "Listed"))

	seedPages := filepath.Join(directory, "seed-pages.txt")
	require.NoError(t, os.WriteFile(seedPages, []byte(strings.Join([]string{
		server.URL + "/",
		server.URL + "/listed",
		server.URL + "/by-button",
	}, "\n")+"\n"), 0600))
	events := crawl(filepath.Join(directory, "delegated.jsonl"), seedPages)

	require.True(t, clicked(events, "Listed"), "the link itself is still clicked and journaled")
	require.True(t, clicked(events, "Old"), "a redirecting link is still clicked")
	require.False(t, clicked(events, "Child listed"), "the listed page is not explored again")
	require.True(t, clicked(events, "Child unlisted"), "an unlisted page is explored")
	require.True(t, clicked(events, "Child by-button"), "a page reached by a button is explored")
	require.True(t, clicked(events, "Menu"), "a script-handled link is clicked")
	for _, landing := range delegated(events) {
		require.Equal(t, server.URL+"/listed", landing)
	}
	require.NotEmpty(t, delegated(events))
	// The same header link, offered again by the "Open panel" state, is not
	// clicked a second time: it already loaded its separate seed page.
	require.Equal(t, 1, clicks(events, "Listed", "success"))
	require.GreaterOrEqual(t, followedAgain(events, "Listed"), 1)
	require.Equal(t, 1, clicks(events, "Old", "success"))
	// A link that did not load a separate seed is clicked from every state.
	require.GreaterOrEqual(t, clicks(events, "Unlisted", "success"), 2)
	require.Zero(t, followedAgain(events, "Unlisted"))
	require.GreaterOrEqual(t, clicks(events, "Menu", "success"), 2,
		"a script-handled link is never treated as followed")
	require.Zero(t, followedAgain(events, "Menu"))
	old := linkOutcome(events, "Old")
	require.Equal(t, server.URL+"/listed", old.AfterURL)
	require.NotNil(t, old.SameDocument)
	require.False(t, *old.SameDocument)
}

// bbdump matches this reason literally to keep such skips out of its
// coverage proofs: changing it is a breaking change for the caller.
func TestFollowedSeedLinkReasonIsAStableContract(t *testing.T) {
	require.Equal(t, "link navigation already followed to a separate seed in this crawl", followedSeedLinkReason)
	require.Contains(t, followedSeedLinkReason, "link navigation",
		"bbdump counts link skips by this phrase")
}
