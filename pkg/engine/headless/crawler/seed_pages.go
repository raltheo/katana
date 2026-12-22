package crawler

import (
	"bufio"
	"encoding/json"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
)

// documentMarkerProperty is set on window before a link click. A real
// document navigation (new page load, server redirect, reload) gives the tab a
// fresh window without it; a same-document effect (dropdown, modal, SPA
// router pushState) keeps it.
const documentMarkerProperty = "__katanaDocumentMarker"

// followedSeedLinkReason journals a link click skipped because the same link
// (same control, same href) already loaded a separate seed page in this
// crawl. The caller must not treat it as covered: the page was delegated, not
// explored.
const followedSeedLinkReason = "link navigation already followed to a separate seed in this crawl"

// followedSeedFormReason is the same contract for a GET form whose submission
// already loaded a separate seed page in this crawl.
const followedSeedFormReason = "form submission already followed to a separate seed in this crawl"

// seedPageKey is the comparison form of a page URL in the seed pages list:
// http(s) only, scheme and host lower-cased. The fragment is kept: with hash
// routing, /app#/settings is another screen than /app. Anything else returns
// "" and is never treated as a separate seed.
func seedPageKey(rawURL string) string {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Host == "" {
		return ""
	}
	parsed.Scheme = scheme
	parsed.Host = strings.ToLower(parsed.Host)
	if parsed.Path == "" && parsed.RawPath == "" {
		parsed.Path = "/"
	}
	return parsed.String()
}

// loadSeedPages reads one URL per line. Lines that are not usable http(s)
// URLs are ignored rather than rejected: a page missing from the list is
// simply explored as before, which is the safe direction.
func loadSeedPages(path string) (map[string]struct{}, error) {
	pages := make(map[string]struct{})
	if strings.TrimSpace(path) == "" {
		return pages, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		if key := seedPageKey(scanner.Text()); key != "" {
			pages[key] = struct{}{}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return pages, nil
}

// markDocument tags the current document before a click. It reports whether
// the marker is in place; without it the navigation kind stays unknown.
func markDocument(page *browser.BrowserPage, timeout time.Duration) bool {
	bounded := page.Page
	if timeout > 0 {
		bounded = page.Timeout(timeout)
	}
	result, err := bounded.Eval(`() => { window.` + documentMarkerProperty + ` = true; return window.` + documentMarkerProperty + ` === true }`)
	return err == nil && result != nil && result.Value.Bool()
}

// sameDocumentAfterClick reports whether the tab still shows the document
// marked before the click: nil when it cannot be known.
func sameDocumentAfterClick(page *browser.BrowserPage, timeout time.Duration) *bool {
	bounded := page.Page
	if timeout > 0 {
		bounded = page.Timeout(timeout)
	}
	result, err := bounded.Eval(`() => window.` + documentMarkerProperty + ` === true`)
	if err != nil || result == nil {
		return nil
	}
	same := result.Value.Bool()
	return &same
}

// delegatedToSeed decides whether the state reached by an action is left
// unexplored because the caller crawls that page as its own seed.
//
// All of these must hold, otherwise the state is explored as before:
//   - the action is a plain <a href> click (it has a link navigation key):
//     form submissions, buttons and script controls are always explored,
//     since what they show is not what loading the URL shows;
//   - the click replaced the document (a real page load), as proven by the
//     document marker; same-document effects and unknown outcomes explore;
//   - the landing page is listed as a separate seed and is not this crawl's
//     own seed page.
func (c *Crawler) delegatedToSeed(action *types.Action, navigationKey string, sameDocument *bool, landingURL string) bool {
	if len(c.seedPages) == 0 || action == nil || action.Type != types.ActionTypeLeftClick {
		return false
	}
	if navigationKey == "" || sameDocument == nil || *sameDocument {
		return false
	}
	return c.isSeparateSeedPage(landingURL)
}

func (c *Crawler) isSeparateSeedPage(landingURL string) bool {
	landing := seedPageKey(landingURL)
	if landing == "" || landing == seedPageKey(c.seedURL) {
		return false
	}
	_, listed := c.seedPages[landing]
	return listed
}

// getFormAction returns the parsed action of a plain GET form: a real <form>
// submitted by the browser itself, whose result page is what loading the
// resulting URL shows. POST forms, form-like blocks and forms with an inline
// submit handler return nil.
func getFormAction(action *types.Action) *url.URL {
	if action == nil || action.Type != types.ActionTypeFillForm || action.Form == nil {
		return nil
	}
	form := action.Form
	if !strings.EqualFold(strings.TrimSpace(form.TagName), "form") ||
		!strings.EqualFold(strings.TrimSpace(form.Method), "get") ||
		strings.TrimSpace(form.Attributes["onsubmit"]) != "" {
		return nil
	}
	target, err := url.Parse(strings.TrimSpace(form.Action))
	if err != nil || target.Host == "" {
		return nil
	}
	if scheme := strings.ToLower(target.Scheme); scheme != "http" && scheme != "https" {
		return nil
	}
	return target
}

// formDelegatedToSeed is delegatedToSeed for GET forms. The landing page must
// be the form's own action with a query string (what a native GET submission
// produces: a redirect or a script going elsewhere is explored), reached
// through a real page load, and listed as a separate seed.
func (c *Crawler) formDelegatedToSeed(action *types.Action, sameDocument *bool, landingURL string) bool {
	if len(c.seedPages) == 0 || sameDocument == nil || *sameDocument {
		return false
	}
	target := getFormAction(action)
	if target == nil {
		return false
	}
	landing, err := url.Parse(landingURL)
	if err != nil || landing.RawQuery == "" ||
		!strings.EqualFold(landing.Scheme, target.Scheme) ||
		!strings.EqualFold(landing.Host, target.Host) ||
		landing.EscapedPath() != target.EscapedPath() {
		return false
	}
	return c.isSeparateSeedPage(landingURL)
}

// formSubmissionKey identifies what submitting a GET form sends, wherever the
// form is shown: its action and every control with its current value. Values
// typed by the crawler derive only from these, so equal keys give the same
// request. Controls whose state is not fully described here (checkboxes,
// radios, files, multiple selects) return "": such forms are never skipped.
func formSubmissionKey(action *types.Action) string {
	target := getFormAction(action)
	if target == nil {
		return ""
	}
	type control struct {
		Tag        string
		Type       string
		Name       string
		ID         string
		Value      string
		Disabled   bool
		Attributes map[string]string
		Options    string
	}
	controls := make([]control, 0, len(action.Form.Elements))
	for _, element := range action.Form.Elements {
		if element == nil {
			return ""
		}
		described := control{
			Tag:        strings.ToUpper(element.TagName),
			Type:       strings.ToLower(element.Type),
			Name:       element.Attributes["name"],
			ID:         element.ID,
			Value:      element.Value,
			Disabled:   element.Disabled,
			Attributes: element.Attributes,
		}
		switch described.Tag {
		case "INPUT":
			switch described.Type {
			case "checkbox", "radio", "file", "image":
				return ""
			}
		case "SELECT":
			if _, multiple := element.Attributes["multiple"]; multiple {
				return ""
			}
			described.Options = element.OuterHTML
		case "TEXTAREA", "BUTTON", "FIELDSET", "OUTPUT":
		default:
			return ""
		}
		controls = append(controls, described)
	}
	encoded, err := json.Marshal(struct {
		Version  string
		Action   string
		Form     map[string]string
		Controls []control
	}{"form-submission-1", target.String(), action.Form.Attributes, controls})
	if err != nil {
		return ""
	}
	return sha256Hash(string(encoded))
}
