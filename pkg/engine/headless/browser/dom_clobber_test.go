package browser

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

// A <form> exposes each named control as a property that shadows the form's
// own DOM properties ([LegacyOverrideBuiltIns]): <input name="type"> makes
// form.type that input. archives.grandest.fr has such a hidden field in its
// search form; serializing the form returned a DOM node where Go expects a
// string and the inventory of every page carrying the form failed.

func openTestPage(t *testing.T, html string) *BrowserPage {
	t.Helper()
	skipIfNoBrowser(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, html)
	}))
	t.Cleanup(server.Close)

	launcher, err := NewLauncher(LauncherOptions{
		MaxBrowsers:    1,
		NoSandbox:      true,
		ScopeValidator: func(string) bool { return true },
	})
	require.NoError(t, err)
	t.Cleanup(launcher.Close)
	page, err := launcher.GetPageFromPool()
	require.NoError(t, err)
	t.Cleanup(func() { launcher.PutBrowserToPool(page) })
	require.NoError(t, page.Navigate(server.URL))
	require.NoError(t, page.WaitLoad())
	return page
}

func TestFindNavigationsSurvivesFormFieldNamedType(t *testing.T) {
	page := openTestPage(t, `<!doctype html><html><body>
		<form action="/archive/recherche/simple/n:19" id="arc_form_rech" method="get" onsubmit="return false">
			<input type="text" name="RECH_S" id="ArchivesRECHS">
			<input type="hidden" name="type" value="simple" id="ArchivesType">
			<button type="submit" name="Archives.RECH_Valid">Rechercher</button>
		</form>
		<div id="menu" onclick="this.dataset.open='1'">Menu</div>
		<a href="/next">Next</a>
	</body></html>`)

	listeners, err := page.GetEventListeners()
	require.NoError(t, err)
	var form, menu bool
	for _, listener := range listeners {
		switch listener.Element.ID {
		case "arc_form_rech":
			form = true
			require.Equal(t, "FORM", listener.Element.TagName)
			require.Empty(t, listener.Element.Type, "a form has no type of its own")
			require.Equal(t, "submit", listener.Type)
		case "menu":
			menu = true
		}
	}
	require.True(t, form, "the form listener is inventoried")
	require.True(t, menu, "the other controls of the page are inventoried")

	navigations, err := page.FindNavigations()
	require.NoError(t, err)
	var sawMenu, sawForm bool
	for _, navigation := range navigations {
		if navigation.Element != nil && navigation.Element.ID == "menu" {
			sawMenu = true
		}
		if navigation.Form != nil && navigation.Form.ID == "arc_form_rech" {
			sawForm = true
			require.Equal(t, "get", navigation.Form.Method)
			require.Len(t, navigation.Form.Elements, 3)
		}
	}
	require.True(t, sawMenu)
	require.True(t, sawForm)
}

// Every DOM property the page scripts read on an element, its ancestors or
// its siblings, used as a control name. The form must be described exactly
// like the same form without those controls.
var shadowingControlNames = []string{
	"id", "type", "name", "action", "method", "value", "hidden", "disabled",
	"textContent", "tagName", "outerHTML", "attributes", "className",
	"classList", "elements", "nodeType", "nodeName", "localName", "parentNode",
	"children", "getAttribute", "hasAttribute", "getClientRects",
	"checkVisibility", "getRootNode", "ownerDocument", "querySelectorAll",
	"onsubmit",
}

func TestFormsAreDescribedThroughShadowingControls(t *testing.T) {
	var shadowed, plain string
	for i, name := range shadowingControlNames {
		shadowed += fmt.Sprintf(`<input name=%q value="v">`, name)
		plain += fmt.Sprintf(`<input name="field%d" value="v">`, i)
	}
	page := openTestPage(t, `<!doctype html><html><body><div>
		<form id="shadowed" class="search box" action="/go" method="post" onsubmit="return false">`+shadowed+`
			<button id="shadowed-go" onclick="this.dataset.clicked='yes'">Go</button></form>
		<form id="plain" class="search box" action="/go" method="post" onsubmit="return false">`+plain+`
			<button id="plain-go" onclick="this.dataset.clicked='yes'">Go</button></form>
	</div></body></html>`)

	forms, err := page.GetAllForms()
	require.NoError(t, err)
	require.Len(t, forms, 2)
	byID := map[string]int{}
	for i, form := range forms {
		byID[form.ID] = i
	}
	require.Contains(t, byID, "shadowed")
	require.Contains(t, byID, "plain")
	shadowedForm, plainForm := forms[byID["shadowed"]], forms[byID["plain"]]
	require.Equal(t, "FORM", shadowedForm.TagName)
	require.Equal(t, "search box", shadowedForm.Classes)
	require.Equal(t, "post", shadowedForm.Method)
	require.Equal(t, plainForm.Action, shadowedForm.Action)
	require.True(t, strings.HasSuffix(shadowedForm.Action, "/go"), shadowedForm.Action)
	require.Equal(t, "/go", shadowedForm.Attributes["action"])
	require.Len(t, shadowedForm.Elements, len(shadowingControlNames)+1)
	require.True(t, strings.HasSuffix(shadowedForm.XPath, "/html/body/div/form[1]"), shadowedForm.XPath)
	require.Equal(t, strings.Replace(plainForm.XPath, "form[2]", "form[1]", 1), shadowedForm.XPath)
	for i, element := range shadowedForm.Elements[:len(shadowingControlNames)] {
		require.Equal(t, shadowingControlNames[i], element.Attributes["name"])
		require.Equal(t, "INPUT", element.TagName)
		require.Equal(t, "v", element.Value)
	}

	listeners, err := page.GetEventListeners()
	require.NoError(t, err)
	elements := map[string]map[string]bool{}
	data := map[string]*types.HTMLElement{}
	for _, listener := range listeners {
		if elements[listener.Element.ID] == nil {
			elements[listener.Element.ID] = map[string]bool{}
		}
		elements[listener.Element.ID][listener.Type] = true
		data[listener.Element.ID] = listener.Element
	}
	require.True(t, elements["shadowed"]["submit"], "the real onsubmit handler is found behind name=onsubmit")
	require.True(t, elements["plain"]["submit"])
	require.True(t, elements["shadowed-go"]["click"])

	for _, ids := range [][2]string{{"shadowed", "plain"}, {"shadowed-go", "plain-go"}} {
		shadowedElement, err := page.GetElementFromXpath(data[ids[0]].XPath)
		require.NoError(t, err)
		plainElement, err := page.GetElementFromXpath(data[ids[1]].XPath)
		require.NoError(t, err)
		require.Equal(t, ids[0], shadowedElement.ID, "the xpath walks through the shadowed form")
		require.Equal(t, ids[1], plainElement.ID)
		require.Equal(t, plainElement.TagName, shadowedElement.TagName)
		require.Equal(t, plainElement.Classes, shadowedElement.Classes)
		require.Equal(t, plainElement.Type, shadowedElement.Type)
		require.Equal(t, plainElement.Hidden, shadowedElement.Hidden)
		require.Equal(t, plainElement.Visible, shadowedElement.Visible)
		require.Equal(t, plainElement.Disabled, shadowedElement.Disabled)
		require.Equal(t, plainElement.Value, shadowedElement.Value)
		require.Equal(t, plainElement.Cursor, shadowedElement.Cursor)
		require.True(t, shadowedElement.Visible)
		require.False(t, shadowedElement.Disabled)

		// The CSS deep locator resolves to the same node.
		resolved, err := page.GetElementData(shadowedElement)
		require.NoError(t, err)
		require.Equal(t, ids[0], resolved.ID)
	}

	navigations, err := page.FindNavigations()
	require.NoError(t, err)
	// Both forms yield the same navigations: the shadowed one is no longer lost.
	found := map[string]int{}
	for _, navigation := range navigations {
		if navigation.Form != nil {
			found["form:"+navigation.Form.ID]++
		}
		if navigation.Element != nil {
			found["element:"+navigation.Element.ID]++
		}
	}
	require.Equal(t, 1, found["form:shadowed"])
	require.Equal(t, found["form:plain"], found["form:shadowed"])
	require.Equal(t, found["element:plain"], found["element:shadowed"])
	require.Equal(t, found["element:plain-go"], found["element:shadowed-go"])
}

func TestInventorySurvivesUnusualElementValues(t *testing.T) {
	page := openTestPage(t, `<!doctype html><html><body>
		<x-odd id="odd" onclick="1">Odd</x-odd>
		<x-broken id="broken" onclick="1">Broken</x-broken>
		<div id="folded" hidden="until-found" onclick="1">Folded</div>
		<button id="ok" onclick="1">Ok</button>
		<a id="link" href="/next">Next</a>
		<form id="f" onsubmit="return false"><input is="x-bad-input" name="bad"><input name="q"></form>
		<script>
			customElements.define('x-odd', class extends HTMLElement {
				get type() { return {kind: 'object'}; }
				get name() { return 42; }
				get value() { return {v: 1}; }
			});
			customElements.define('x-broken', class extends HTMLElement {
				get textContent() { throw new Error('boom'); }
			});
			customElements.define('x-bad-input', class extends HTMLInputElement {
				get textContent() { throw new Error('boom'); }
			}, {extends: 'input'});
		</script>
	</body></html>`)

	listeners, err := page.GetEventListeners()
	require.NoError(t, err)
	byID := map[string]*types.HTMLElement{}
	for _, listener := range listeners {
		byID[listener.Element.ID] = listener.Element
	}
	require.Contains(t, byID, "ok")
	require.Contains(t, byID, "odd")
	require.Empty(t, byID["odd"].Type, "an object type is dropped, not sent to Go")
	require.Equal(t, "[object Object]", byID["odd"].Value)
	require.Contains(t, byID, "folded")
	require.True(t, byID["folded"].Hidden, `hidden="until-found" is hidden`)
	require.False(t, byID["folded"].Visible)
	require.NotContains(t, byID, "broken", "an element that cannot be described is skipped alone")
	require.Contains(t, byID, "f")

	elements, err := page.GetAllElements("*")
	require.NoError(t, err)
	seen := map[string]bool{}
	for _, element := range elements {
		seen[element.ID] = true
	}
	require.True(t, seen["ok"])
	require.True(t, seen["link"], "elements after the broken one are still described")
	require.False(t, seen["broken"])

	forms, err := page.GetAllForms()
	require.NoError(t, err)
	require.Len(t, forms, 1)
	require.Len(t, forms[0].Elements, 1, "the broken control is skipped, the input is kept")
	require.Equal(t, "q", forms[0].Elements[0].Attributes["name"])

	_, err = page.FindNavigations()
	require.NoError(t, err)
}
