package crawler

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func getForm(action string, elements ...*types.HTMLElement) *types.Action {
	return &types.Action{Type: types.ActionTypeFillForm, Form: &types.HTMLForm{
		TagName: "FORM", Method: "get", Action: action, Elements: elements,
	}}
}

func textInput(name, value string) *types.HTMLElement {
	return &types.HTMLElement{TagName: "INPUT", Type: "text", Value: value,
		Attributes: map[string]string{"name": name, "type": "text"}}
}

func TestFormDelegationRequiresEveryCondition(t *testing.T) {
	newDocument, sameDocument := false, true
	const landing = "https://shop.test/search?q=katana"
	c := &Crawler{
		seedURL: "https://shop.test/",
		seedPages: map[string]struct{}{
			landing:                          {},
			"https://shop.test/":             {},
			"https://shop.test/search":       {},
			"https://shop.test/other?q=1":    {},
			"https://cdn.test/search?q=1":    {},
			"https://shop.test/?q=home":      {},
			"https://shop.test/search?own=1": {},
		},
	}
	form := getForm("https://shop.test/search", textInput("q", ""))
	require.True(t, c.formDelegatedToSeed(form, &newDocument, landing))
	require.True(t, c.formDelegatedToSeed(getForm("https://shop.test/search?old=1"), &newDocument, landing),
		"a GET submission replaces the query of its action")

	require.False(t, c.formDelegatedToSeed(form, &sameDocument, landing), "in-page search")
	require.False(t, c.formDelegatedToSeed(form, nil, landing), "unknown outcome")
	require.False(t, c.formDelegatedToSeed(form, &newDocument, "https://shop.test/search?q=unlisted"))
	require.False(t, c.formDelegatedToSeed(form, &newDocument, "https://shop.test/search"), "no submitted field")
	require.False(t, c.formDelegatedToSeed(form, &newDocument, "https://shop.test/other?q=1"), "redirected")
	require.False(t, c.formDelegatedToSeed(form, &newDocument, "https://cdn.test/search?q=1"), "other host")
	require.False(t, (&Crawler{seedURL: "https://shop.test/"}).formDelegatedToSeed(form, &newDocument, landing), "no list")
	require.False(t, (&Crawler{seedURL: landing, seedPages: c.seedPages}).formDelegatedToSeed(form, &newDocument, landing),
		"the crawl's own seed is explored")

	post := getForm("https://shop.test/search")
	post.Form.Method = "post"
	require.False(t, c.formDelegatedToSeed(post, &newDocument, landing), "POST results differ from the URL")
	noMethod := getForm("https://shop.test/search")
	noMethod.Form.Method = ""
	require.False(t, c.formDelegatedToSeed(noMethod, &newDocument, landing))
	block := getForm("https://shop.test/search")
	block.Form.TagName = "DIV"
	require.False(t, c.formDelegatedToSeed(block, &newDocument, landing), "form-like block")
	scripted := getForm("https://shop.test/search")
	scripted.Form.Attributes = map[string]string{"onsubmit": "track()"}
	require.False(t, c.formDelegatedToSeed(scripted, &newDocument, landing))
	require.False(t, c.formDelegatedToSeed(&types.Action{Type: types.ActionTypeLeftClick}, &newDocument, landing))
}

func TestFormSubmissionKeySeparatesEveryDifferentRequest(t *testing.T) {
	base := func() *types.Action {
		return getForm("https://shop.test/search", textInput("q", ""), &types.HTMLElement{
			TagName: "SELECT", Type: "select-one", Value: "a", OuterHTML: "<select><option>a</option></select>",
			Attributes: map[string]string{"name": "s"},
		})
	}
	key := formSubmissionKey(base())
	require.NotEmpty(t, key)
	same := base()
	same.OriginID = "another-state"
	same.Form.XPath = "/html/body/form[2]"
	same.Form.Elements[0].XPath = "/elsewhere"
	require.Equal(t, key, formSubmissionKey(same), "where the form is shown does not matter")

	for name, change := range map[string]func(*types.Action){
		"action":      func(a *types.Action) { a.Form.Action = "https://shop.test/find" },
		"value":       func(a *types.Action) { a.Form.Elements[0].Value = "typed" },
		"field name":  func(a *types.Action) { a.Form.Elements[0].Attributes["name"] = "x" },
		"placeholder": func(a *types.Action) { a.Form.Elements[0].Attributes["placeholder"] = "hint" },
		"choice":      func(a *types.Action) { a.Form.Elements[1].Value = "b" },
		"options":     func(a *types.Action) { a.Form.Elements[1].OuterHTML = "<select></select>" },
		"disabled":    func(a *types.Action) { a.Form.Elements[0].Disabled = true },
		"extra field": func(a *types.Action) { a.Form.Elements = append(a.Form.Elements, textInput("page", "2")) },
		"form attr":   func(a *types.Action) { a.Form.Attributes = map[string]string{"target": "_blank"} },
	} {
		changed := base()
		change(changed)
		require.NotEmpty(t, formSubmissionKey(changed), name)
		require.NotEqual(t, key, formSubmissionKey(changed), name)
	}
	for _, kind := range []string{"checkbox", "radio", "file", "image"} {
		form := base()
		form.Form.Elements[0].Type = kind
		require.Empty(t, formSubmissionKey(form), kind)
	}
	multiple := base()
	multiple.Form.Elements[1].Attributes["multiple"] = ""
	require.Empty(t, formSubmissionKey(multiple))
	custom := base()
	custom.Form.Elements[0].TagName = "MY-FIELD"
	require.Empty(t, formSubmissionKey(custom))
	post := base()
	post.Form.Method = "post"
	require.Empty(t, formSubmissionKey(post))
}

// bbdump matches this reason literally, like followedSeedLinkReason.
func TestFollowedSeedFormReasonIsAStableContract(t *testing.T) {
	require.Equal(t, "form submission already followed to a separate seed in this crawl", followedSeedFormReason)
}

type fastCrawl struct {
	events  []actionJournalEvent
	elapsed time.Duration
	crawler *Crawler
}

func runFastCrawl(t *testing.T, server *httptest.Server, name string, change func(*Options)) fastCrawl {
	t.Helper()
	journal := filepath.Join(t.TempDir(), name+".jsonl")
	options := Options{
		MaxBrowsers: 1, MaxDepth: 2, MaxActionDepth: 2, MaxActionsPerState: 50, MaxActionsPerCrawl: 200,
		MaxFailureCount: 50, ContinueOnActionFailure: true, ActionLogFile: journal,
		PageMaxTimeout: 10 * time.Second, PageLoadStrategy: "heuristic", DOMWaitTime: 5, NoSandbox: true,
		MaxActionRuntime: 45 * time.Second, ActionPreflightTimeout: 2 * time.Second,
		ActionSignalTimeout: 2 * time.Second, ActionQuietPeriod: 750 * time.Millisecond,
		AutomaticFormFill: true, AutomaticScroll: true, ScrollStep: 700, ScrollDelay: 20, MaxScrollSteps: 10,
		Logger:         slog.Default(),
		ScopeValidator: func(rawURL string) bool { return strings.HasPrefix(rawURL, server.URL) },
	}
	if change != nil {
		change(&options)
	}
	crawler, err := New(options)
	require.NoError(t, err)
	started := time.Now()
	require.NoError(t, crawler.Crawl(server.URL+"/"))
	elapsed := time.Since(started)
	crawler.Close()
	return fastCrawl{readJournal(t, journal), elapsed, crawler}
}

// played lists the distinct controls that were successfully used, with where
// they led: what the crawl covered, whatever the order or repetitions.
func (f fastCrawl) played(server string) []string {
	seen := map[string]struct{}{}
	for _, event := range f.events {
		if event.Stage != "attempt" || event.Result != "success" {
			continue
		}
		label := string(event.ActionType)
		if event.Element != nil {
			label += " " + event.Element.Tag + " " + strings.TrimSpace(event.Element.Text)
		}
		seen[label+" -> "+strings.TrimPrefix(event.AfterURL, server)] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for item := range seen {
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func (f fastCrawl) count(stage, result, text, reason string) int {
	count := 0
	for _, event := range f.events {
		if event.Stage != stage || event.Result != result || !strings.Contains(event.Reason, reason) {
			continue
		}
		if text != "" && (event.Element == nil || strings.TrimSpace(event.Element.Text) != text) {
			continue
		}
		count++
	}
	return count
}

func fastFixture(t *testing.T) *httptest.Server {
	t.Helper()
	header := `<a href="#main" style="position:absolute;left:-9999px">Skip to content</a>
<a href="/plain">Plain</a>
<button type="button" id="menu">Menu</button>
<ul id="sub" hidden><li><a href="/in-menu">In menu</a></li></ul>
<form action="/search" method="get"><input type="text" name="q" placeholder="hello"><button type="submit">Search</button></form>
<script>document.getElementById('menu').addEventListener('click', function () {
  var s = document.getElementById('sub'); s.hidden = !s.hidden;
});</script>`
	page := func(title, body string) string {
		header := header
		if title != "Home" {
			header = ""
		}
		return `<!doctype html><html><head><title>` + title + `</title></head><body>` + header +
			`<main id="main"><h1>` + title + `</h1>` + body + strings.Repeat("<p>text</p>", 40) + `</main></body></html>`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			_, _ = fmt.Fprint(w, page("Home", `<button type="button" onclick="document.getElementById('late').hidden=false">Reveal</button><p id="late" hidden>Late</p>`))
		case "/plain":
			_, _ = fmt.Fprint(w, page("Plain", `<button type="button" onclick="document.title='x'">On plain</button>`))
		case "/in-menu":
			_, _ = fmt.Fprint(w, page("In menu", ""))
		case "/search":
			_, _ = fmt.Fprint(w, page("Results", `<button type="button">On results</button>`))
		default:
			http.NotFound(w, r)
		}
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

func TestFastRestoreCoversTheSameActions(t *testing.T) {
	server := fastFixture(t)
	fast := runFastCrawl(t, server, "fast", nil)
	// The historical timing is selected by leaving the signal waits off.
	slow := runFastCrawl(t, server, "slow", func(options *Options) { options.ActionSignalTimeout = 0 })
	require.Equal(t, slow.played(server.URL), fast.played(server.URL))
	require.Contains(t, strings.Join(fast.played(server.URL), "\n"), "In menu -> /in-menu",
		"a control inside an opened menu is still reached")
	require.Less(t, fast.elapsed, slow.elapsed*2/3)
	t.Logf("fast=%s slow=%s", fast.elapsed, slow.elapsed)

	// The skip link is announced visible but no click can ever reach it.
	require.Zero(t, fast.count("attempt", "started", "Skip to content", ""))
	require.Positive(t, fast.count("discovered", "deferred", "Skip to content", "outside the scrollable page"))
}

func TestGetFormToSeparateSeedIsSubmittedOnce(t *testing.T) {
	server := fastFixture(t)
	seedPages := filepath.Join(t.TempDir(), "seeds.txt")
	require.NoError(t, os.WriteFile(seedPages, []byte(server.URL+"/\n"+server.URL+"/search?q=hello\n"), 0600))
	crawl := runFastCrawl(t, server, "form", func(options *Options) { options.SeedPagesFile = seedPages })

	submitted := 0
	for _, event := range crawl.events {
		if event.Stage == "attempt" && event.Result == "success" && event.ActionType == types.ActionTypeFillForm {
			submitted++
			require.Equal(t, server.URL+"/search?q=hello", event.AfterURL)
			require.NotNil(t, event.SameDocument)
			require.False(t, *event.SameDocument)
		}
	}
	require.GreaterOrEqual(t, submitted, 1, "the form is submitted for real")
	require.Positive(t, crawl.count("attempt", "deduplicated", "", followedSeedFormReason))
	require.Zero(t, crawl.count("attempt", "success", "On results", ""), "the results page is left to its seed")
	require.Positive(t, crawl.count("attempt", "success", "On plain", ""), "an unlisted page is explored")

	without := runFastCrawl(t, server, "form-off", nil)
	require.Positive(t, without.count("attempt", "success", "On results", ""), "without a list it is explored")
	require.Zero(t, without.count("attempt", "deduplicated", "", followedSeedFormReason))
}

// A handler attached long after the page looks finished must not be lost.
func TestClickWithoutEffectAfterQuickRestoreIsPlayedAgain(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/" {
			_, _ = fmt.Fprintf(w, `<!doctype html><html><body><h1>%s</h1></body></html>`, r.URL.Path)
			return
		}
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Home</h1>
<button type="button" onclick="location.href='/one'">One</button><button type="button" id="late">Late</button><p id="out"></p>
<script>setTimeout(function () { document.getElementById('late').addEventListener('click', function () {
  document.getElementById('out').innerHTML = '<button type="button">Opened</button>'; }); }, 3500);</script></body></html>`)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	crawl := runFastCrawl(t, server, "late", func(options *Options) { options.AutomaticFormFill = false })
	changed := false
	for _, event := range crawl.events {
		if event.Stage == "attempt" && event.Result == "success" && event.Element != nil &&
			event.Element.Text == "Late" && event.DOMChanged {
			changed = true
		}
	}
	require.True(t, changed)
}

func TestLazyContentIsStillDiscoveredByScrolling(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Home</h1><a href="/lazy">Lazy</a><a href="/lazy?again=1">Again</a></body></html>`)
			return
		}
		if r.URL.Path == "/found" {
			_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Found</h1></body></html>`)
			return
		}
		_, _ = fmt.Fprint(w, `<!doctype html><html><body><h1>Lazy</h1><div style="height:3000px"></div><div id="slot"></div>
<script>addEventListener('scroll', function () { if (scrollY > 100 && !document.getElementById('f'))
  document.getElementById('slot').innerHTML = '<a id="f" href="/found">Lazy link</a>'; });</script></body></html>`)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	crawl := runFastCrawl(t, server, "lazy", nil)
	require.Equal(t, 2, crawl.count("discovered", "queued", "Lazy link", ""), "both pages are scrolled before their inventory")
}

func TestOffScreenOnlyFlagsUnreachableElements(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/rtl" {
			_, _ = fmt.Fprint(w, `<!doctype html><html dir="rtl"><body><a href="#x" style="position:absolute;left:-500px;width:50px">rtl</a></body></html>`)
			return
		}
		_, _ = fmt.Fprint(w, `<!doctype html><html><head><style>
@keyframes slide { from { transform: translateX(-3000px) } to { transform: translateX(0) } }
</style></head><body style="height:4000px">
<a href="#x" style="position:absolute;left:-9999px">left</a>
<a href="#x" style="position:absolute;top:-500px">above</a>
<a href="#x" style="position:absolute;left:-20px;width:60px">partly</a>
<a href="#x" style="position:absolute;top:3500px">below</a>
<a href="#x" style="position:absolute;left:5000px">right</a>
<a href="#x">normal</a>
<a href="#x" style="display:inline-block;animation:slide 60s linear infinite">animated</a>
<div id="scroller" style="width:100px;overflow:auto;white-space:nowrap"><a href="#x" style="display:inline-block;width:900px">inner</a><span style="display:inline-block;width:3000px">-</span></div>
<script>document.getElementById('scroller').scrollLeft = 2000; scrollTo(0, 1500);</script></body></html>`)
	}))
	defer server.Close()
	crawler, err := New(Options{MaxBrowsers: 1, PageMaxTimeout: 10 * time.Second, PageLoadStrategy: "load", NoSandbox: true,
		ScopeValidator: func(string) bool { return true }})
	require.NoError(t, err)
	defer crawler.Close()
	page, err := crawler.launcher.GetPageFromPool()
	require.NoError(t, err)
	flags := func(path string) map[string]bool {
		require.NoError(t, page.Navigate(server.URL+path))
		require.NoError(t, page.WaitLoad())
		elements, err := page.GetAllElements("a")
		require.NoError(t, err)
		out := map[string]bool{}
		for _, element := range elements {
			require.True(t, element.Visible, element.TextContent)
			out[element.TextContent] = element.OffScreen
		}
		return out
	}
	require.Equal(t, map[string]bool{
		"left": true, "above": true, "partly": false, "below": false, "right": false,
		"normal": false, "animated": false, "inner": false,
	}, flags("/"))
	require.Equal(t, map[string]bool{"rtl": false}, flags("/rtl"))
	crawler.launcher.PutBrowserToPool(page)
}

// Rod's own mouse ignores the page timeout. A click handler that never returns
// keeps Chrome from acknowledging the event.
func TestClickPointHonoursThePageTimeout(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprint(w, `<!doctype html><html><body style="margin:0"><button style="width:200px;height:200px" onclick="const e=Date.now()+8000;while(Date.now()<e){}">Freeze</button></body></html>`)
	}))
	defer server.Close()
	crawler, err := New(Options{MaxBrowsers: 1, PageMaxTimeout: 10 * time.Second, PageLoadStrategy: "load", NoSandbox: true,
		ScopeValidator: func(string) bool { return true }})
	require.NoError(t, err)
	defer crawler.Close()
	page, err := crawler.launcher.GetPageFromPool()
	require.NoError(t, err)
	require.NoError(t, page.Navigate(server.URL))
	require.NoError(t, page.WaitLoad())
	bounded := *page
	bounded.Page = page.Timeout(time.Second)
	started := time.Now()
	err = bounded.ClickPoint(proto.NewPoint(50, 50))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(started), 4*time.Second)
	crawler.launcher.DiscardBrowserPage(page)
}

// The layout shifts when the mouse arrives: the click must follow its target
// instead of landing on the neighbour that took its place.
func TestClickFollowsATargetThatMoves(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path != "/" {
			_, _ = fmt.Fprintf(w, `<!doctype html><html><body><h1>%s</h1></body></html>`, r.URL.Path)
			return
		}
		_, _ = fmt.Fprint(w, `<!doctype html><html><body style="margin:0">
<div id="space" style="height:120px"></div>
<a href="/wanted" id="wanted" style="display:block;height:40px">Wanted</a>
<a href="/neighbour" style="display:block;height:40px">Neighbour</a>
<script>document.getElementById('wanted').addEventListener('mouseenter', function () {
  document.getElementById('space').style.height = '80px'; }, {once: true});</script></body></html>`)
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	crawl := runFastCrawl(t, server, "moving", nil)
	checked := 0
	for _, event := range crawl.events {
		if event.Stage == "attempt" && event.Result == "success" && event.NavigationURL != "" {
			checked++
			require.Equal(t, event.NavigationURL, event.AfterURL, event.Element.Text)
		}
	}
	require.GreaterOrEqual(t, checked, 2)
	require.Positive(t, crawl.count("preflight", "reaimed", "Wanted", ""))
}

// A call that ignores the action context used to freeze the whole crawl. The
// watchdog cuts it, keeps its stacks, and the action is replayed.
func TestBlockedActionIsCutAndReplayed(t *testing.T) {
	previous := actionWatchdogGrace
	actionWatchdogGrace = time.Second
	defer func() { actionWatchdogGrace = previous }()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body><h1>%s</h1><a href="/one">One</a></body></html>`, r.URL.Path)
	}))
	defer server.Close()
	external := launchSharedChrome(t)
	blocked := 0
	directory := ""
	crawl := runFastCrawl(t, server, "blocked", func(options *Options) {
		options.ChromeWSUrl = external.ControlURL
		options.MaxActionRuntime = 12 * time.Second
		options.MaxActionRetries = 1
		options.MaxActionDepth = 1
		directory = filepath.Dir(options.ActionLogFile)
		options.Hooks.BeforeAction = func(page *browser.BrowserPage, action *types.Action) error {
			if action.Type == types.ActionTypeLeftClick && blocked == 0 {
				blocked++
				_, err := page.Context(context.Background()).Eval(`() => { for (;;) {} }`)
				return err
			}
			return nil
		}
	})
	require.Equal(t, 1, blocked)
	require.Equal(t, 1, crawl.count("attempt", "retry", "One", "action runtime limit reached"))
	require.Positive(t, crawl.count("attempt", "success", "One", ""))
	require.Less(t, crawl.elapsed, 60*time.Second)
	saved, err := filepath.Glob(filepath.Join(directory, "blocked-action-*.txt"))
	require.NoError(t, err)
	require.Len(t, saved, 1)
	content, err := os.ReadFile(saved[0])
	require.NoError(t, err)
	require.Contains(t, string(content), "crawlFn")
	require.Equal(t, external.UserTabs, external.PageCount(t), "the stuck tab is closed, the user's tab is kept")
}

type sharedChrome struct {
	ControlURL string
	UserTabs   int
	browser    *rod.Browser
}

func launchSharedChrome(t *testing.T) *sharedChrome {
	t.Helper()
	control := launcher.New().Headless(true).NoSandbox(true).UserDataDir(t.TempDir())
	controlURL, err := control.Launch()
	require.NoError(t, err)
	t.Cleanup(control.Kill)
	chrome := &sharedChrome{ControlURL: controlURL, browser: rod.New().ControlURL(controlURL)}
	require.NoError(t, chrome.browser.Connect())
	_, err = chrome.browser.Page(proto.TargetCreateTarget{URL: "about:blank"})
	require.NoError(t, err)
	chrome.UserTabs = chrome.PageCount(t)
	return chrome
}

func (s *sharedChrome) PageCount(t *testing.T) int {
	t.Helper()
	time.Sleep(300 * time.Millisecond)
	targets, err := proto.TargetGetTargets{}.Call(s.browser)
	require.NoError(t, err)
	count := 0
	for _, target := range targets.TargetInfos {
		if target.Type == proto.TargetTargetInfoTypePage {
			count++
		}
	}
	return count
}

// After a link opened a new tab, Chrome leaves the crawled tab hidden: the
// following clicks must not wait for it.
func TestCrawledTabReturnsToForeground(t *testing.T) {
	external := launchSharedChrome(t)
	crawler, err := New(Options{MaxBrowsers: 1, PageMaxTimeout: 10 * time.Second, PageLoadStrategy: "load",
		ChromeWSUrl: external.ControlURL, ScopeValidator: func(string) bool { return true }})
	require.NoError(t, err)
	defer crawler.Close()
	page, err := crawler.launcher.GetPageFromPool()
	require.NoError(t, err)
	visibility := func() string {
		value, err := page.Eval(`() => document.visibilityState`)
		require.NoError(t, err)
		return value.Value.Str()
	}
	page.EnsureForeground()
	require.Equal(t, "visible", visibility())
	other, err := external.browser.Page(proto.TargetCreateTarget{URL: "about:blank"})
	require.NoError(t, err)
	require.NoError(t, proto.PageBringToFront{}.Call(other))
	time.Sleep(300 * time.Millisecond)
	if visibility() != "hidden" {
		t.Skip("this Chrome keeps background tabs visible")
	}
	page.EnsureForeground()
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, "visible", visibility())
	crawler.launcher.PutBrowserToPool(page)
}

func pageServer(t *testing.T, page func(r *http.Request) string) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<!doctype html><html><body>%s</body></html>`, page(r))
	}))
	t.Cleanup(server.Close)
	return server
}

// Once the banner is dismissed, the seed never comes back as it was recorded.
// The page it became is learned after one full wait, then restored quickly.
func TestDismissedBannerDoesNotSlowEveryRestore(t *testing.T) {
	server := pageServer(t, func(r *http.Request) string {
		if r.URL.Path != "/" {
			return "<h1>" + r.URL.Path + "</h1>"
		}
		body := ""
		if _, err := r.Cookie("ok"); err != nil {
			body = `<div id="banner"><button onclick="document.cookie='ok=1;path=/';this.parentNode.remove()">Accept</button></div>`
		}
		for _, name := range []string{"one", "two", "three", "four", "five"} {
			body += `<a href="/` + name + `">` + name + `</a> `
		}
		return body
	})
	crawl := runFastCrawl(t, server, "banner", func(options *Options) { options.MaxActionDepth = 1 })
	require.NotEmpty(t, crawl.crawler.settledAs)
	require.GreaterOrEqual(t, crawl.crawler.quickRestores, 3)
	for _, name := range []string{"one", "two", "three", "four", "five"} {
		require.Equal(t, 1, crawl.count("attempt", "success", name, ""), name)
	}
}

// Two links to one page: its inventory is made once and its links are played.
func TestKnownPageIsInventoriedOnce(t *testing.T) {
	server := pageServer(t, func(r *http.Request) string {
		switch r.URL.Path {
		case "/":
			return `<a href="/shared" class="a">First way</a><p><a href="/shared" class="b" id="b">Second way</a></p>`
		case "/shared":
			return `<h1>Shared</h1><a href="/deep">Deep</a>`
		}
		return "<h1>" + r.URL.Path + "</h1>"
	})
	crawl := runFastCrawl(t, server, "known", nil)
	inventories, landings := 0, map[string]struct{}{}
	for _, event := range crawl.events {
		if event.Stage == "state" && event.Result == "inventoried" && strings.HasSuffix(event.AfterURL, "/shared") {
			inventories++
		}
		if event.Stage == "attempt" && event.Result == "success" && strings.HasSuffix(event.AfterURL, "/shared") {
			landings[event.AfterStateID] = struct{}{}
		}
	}
	require.Equal(t, 1, crawl.count("attempt", "success", "First way", ""))
	require.Equal(t, 1, crawl.count("attempt", "success", "Second way", ""))
	require.Equal(t, 1, inventories)
	require.Len(t, landings, 1)
	require.Positive(t, crawl.count("attempt", "success", "Deep", ""))
}

// An inventory cut by the per-state limit is not final: the next visit queues
// what was left out.
func TestTruncatedInventoryContinuesAtTheNextVisit(t *testing.T) {
	server := pageServer(t, func(r *http.Request) string {
		switch r.URL.Path {
		case "/":
			return `<a href="/shared" class="a">First way</a><p><a href="/shared" class="b" id="b">Second way</a></p>`
		case "/shared":
			return `<h1>Shared</h1><a href="/d1">D1</a> <a href="/d2">D2</a> <a href="/d3">D3</a> <a href="/d4">D4</a>`
		}
		return "<h1>" + r.URL.Path + "</h1>"
	})
	crawl := runFastCrawl(t, server, "truncated", func(options *Options) { options.MaxActionsPerState = 2 })
	for _, name := range []string{"D1", "D2", "D3", "D4"} {
		require.Positive(t, crawl.count("attempt", "success", name, ""), name)
	}
}

// Opening a new tab leaves the page as it was, but it is an effect: the link
// must not be clicked a second time.
func TestLinkOpeningATabIsClickedOnce(t *testing.T) {
	var mutex sync.Mutex
	opened := 0
	server := pageServer(t, func(r *http.Request) string {
		if r.URL.Path == "/" {
			return `<a href="/one">One</a> <a href="/tab" target="_blank">Tab</a> <a href="/two">Two</a>`
		}
		if r.URL.Path == "/tab" {
			mutex.Lock()
			opened++
			mutex.Unlock()
		}
		return "<h1>" + r.URL.Path + "</h1>"
	})
	crawl := runFastCrawl(t, server, "tab", func(options *Options) { options.MaxActionDepth, options.CaptureNewTabs = 1, true })
	require.Equal(t, 1, crawl.count("attempt", "success", "Tab", ""))
	require.Positive(t, crawl.crawler.quickRestores)
	require.Equal(t, 1, crawl.count("popup", "captured", "", ""))
	mutex.Lock()
	defer mutex.Unlock()
	require.LessOrEqual(t, opened, 2, "the click, and the popup page explored on its own")
}
