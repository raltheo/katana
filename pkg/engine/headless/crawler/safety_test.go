package crawler

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/adrianbrad/queue"
	"github.com/projectdiscovery/katana/pkg/engine/headless/types"
	"github.com/stretchr/testify/require"
)

func TestDeniedActionUsesNarrowSafetyVocabulary(t *testing.T) {
	for _, value := range []string{
		"Logout", "log out", "Sign out", "sign-out", "signout",
		"signOut", "Delete", "deleteProject", "Remove", "Pay",
		"/account/logout", "?action=delete",
	} {
		require.True(t, containsDeniedAction(value), "expected denied term in %q", value)
	}
	// English terms stay denied next to accents, digits-free punctuation and
	// French words, but not inside an accented word.
	for _, value := range []string{
		"Pay é", "é pay", "Payé: delete", "Déconnexion / logout", "supprimé-delete",
	} {
		require.True(t, containsDeniedAction(value), "expected denied term in %q", value)
	}
	for _, value := range []string{
		"disconnect", "exit", "terminate", "sign in", "payment",
		"payload", "repayment", "display", "removeable",
	} {
		require.False(t, containsDeniedAction(value), "unexpected denied term in %q", value)
	}
}

func TestDeniedActionCoversFrenchAccountActions(t *testing.T) {
	for _, value := range []string{
		"Supprimer mon compte", "SUPPRIMER", "Suppression du compte", "supprimez",
		"btnSupprimer", "supprimé", "/espace-perso/suppression/n:18",
		"?action=supprimer", "Se déconnecter", "Déconnexion", "DÉCONNEXION",
		"/deconnexion", "/se-deconnecter", "/d%C3%A9connexion",
		"Désinscription", "se désinscrire", "Se désabonner", "désabonnement",
		"Désactiver mon compte", "désactivation", "Résilier", "résiliation",
		"Résiliez votre abonnement", "Payer", "payer maintenant",
	} {
		require.True(t, containsDeniedAction(value), "expected denied term in %q", value)
	}
	for _, value := range []string{
		"Connexion", "Se connecter", "Se reconnecter", "Reconnexion",
		"Inscription", "S'inscrire", "S'abonner", "Abonnement", "Activer",
		"Paiement", "Moyens de paiement", "Payant", "Paysage", "Supplément",
		"Effacer", "Effacer les filtres", "Rechercher", "Mon espace perso",
		"Modifier mon profil", "résilient", "résilience", "codeconnexion",
		"Désolé", "Prépayer", "carte prépayée", "Recharger ma carte prépayée",
		"Cartes prépayées", "prépayé", "/espace-perso/edit/n:18",
		"/espace-perso/index/n:18",
	} {
		require.False(t, containsDeniedAction(value), "unexpected denied term in %q", value)
	}
	for _, label := range []string{
		"Supprimer mon compte", "  Se\n\t déconnecter ", "Résilier mon abonnement",
		"Je confirme la suppression définitive de mon compte",
	} {
		require.True(t, isDeniedElement(&types.HTMLElement{TagName: "BUTTON", TextContent: label}), label)
	}
	// Texts seen on mobile.free.fr and b2b.prepaye.free.fr: long texts that
	// mention the vocabulary are not destructive controls.
	for _, text := range []string{
		"Comment profiter des 10€ remboursés sur les frais de résiliation de mon ancien opérateur mobile ?",
		"Est-ce que je dois payer pour renvoyer mon ancien téléphone ?",
		"PrixAppleApple Watch SE 3 Cellular 40 mm299€À payer aujourd’hui0€+ Mensualité sur 24 mois",
		"DashboardPortefeuilleCommandesFacturesParamètresSe déconnecterMon portefeuille0€17Montant disponible0€Recharger",
	} {
		require.False(t, isDeniedElement(&types.HTMLElement{TagName: "DIV", TextContent: text}), text)
	}
	// The English vocabulary keeps its previous behaviour on long texts, and
	// the French one still applies to URLs and identifiers of long controls.
	require.True(t, isDeniedElement(&types.HTMLElement{TagName: "DIV", TextContent: "Use this button to delete the whole workspace and everything it contains forever"}))
	require.True(t, isDeniedElement(&types.HTMLElement{
		TagName:     "A",
		TextContent: "Vous souhaitez partir ? Toutes les informations pour quitter votre forfait sont ici",
		Attributes:  map[string]string{"href": "https://mobile.free.fr/account/resilier-mon-compte"},
	}))
	require.True(t, isDeniedElement(&types.HTMLElement{TagName: "DIV", ID: "btn-supprimer-compte", TextContent: "Une longue explication de ce qui arrivera à toutes vos données personnelles"}))
	require.True(t, isDeniedAction(&types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TagName:     "A",
			TextContent: "Mon compte",
			Attributes:  map[string]string{"href": "/espace-perso/suppression/n:18"},
		},
	}), "a link is denied by its destination")
	require.True(t, isDeniedAction(&types.Action{
		Type: types.ActionTypeFillForm,
		Form: &types.HTMLForm{
			Action:   "https://archives.example/espace-perso/edit/n:18",
			Elements: []*types.HTMLElement{{TagName: "BUTTON", TextContent: "Confirmer la suppression"}},
		},
	}), "a form whose submit button deletes the account is denied")
	require.False(t, isDeniedAction(&types.Action{
		Type: types.ActionTypeFillForm,
		Form: &types.HTMLForm{
			Action:   "https://archives.example/espace-perso/edit/n:18",
			Elements: []*types.HTMLElement{{TagName: "BUTTON", TextContent: "Enregistrer"}},
		},
	}), "the profile form itself stays crawlable")
}

func TestElementIdentityFailsClosedOnLocatorDrift(t *testing.T) {
	target := &types.HTMLElement{
		TagName:     "SPAN",
		ID:          "radix-_r_old_",
		Classes:     "tooltip trigger",
		TextContent: "Google Analytics",
		Attributes:  map[string]string{"data-testid": "feature-tooltip-trigger"},
	}
	restored := &types.HTMLElement{
		TagName:     "SPAN",
		ID:          "radix-_r_new_",
		Classes:     "trigger tooltip",
		TextContent: "  Google   Analytics ",
		Attributes:  map[string]string{"data-testid": "feature-tooltip-trigger"},
	}
	wrongTag := *restored
	wrongTag.TagName = "A"
	wrongText := *restored
	wrongText.TextContent = "Jira"
	wrongAttribute := *restored
	wrongAttribute.Attributes = map[string]string{"data-testid": "different-control"}

	require.True(t, isElementMatch(restored, target), "generated IDs and class order may change")
	require.False(t, isElementMatch(&wrongTag, target), "a stale selector must never change element type")
	require.False(t, isElementMatch(&wrongText, target), "a stale selector must never change control text")
	require.False(t, isElementMatch(&wrongAttribute, target), "stable identity attributes must agree")
}

func TestActionDocumentIdentityIncludesSPARoute(t *testing.T) {
	require.True(t, sameActionDocument(
		"https://example.test/#/dashboard?project=1",
		"https://EXAMPLE.test/#/dashboard?project=1",
	))
	require.False(t, sameActionDocument(
		"https://example.test/#/dashboard?project=1",
		"https://example.test/#/integrations",
	))
}

func TestEnqueueNavigationsDefersHiddenAndKeepsDistinctControls(t *testing.T) {
	crawler := &Crawler{
		logger:        slog.Default(),
		crawlQueue:    queue.NewLinked([]*types.Action{}),
		uniqueActions: make(map[string]struct{}),
		options:       Options{MaxActionsPerState: 10},
	}
	state := &types.PageState{UniqueID: "state-a", Depth: 1}
	hidden := &types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TagName: "BUTTON", TextContent: "Hidden menu", Visible: false,
			DeepLocator: []types.ElementLocatorStep{{Type: "element", Selector: "#hidden"}},
		},
	}
	first := &types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TagName: "BUTTON", Classes: "item", TextContent: "First", Visible: true,
			DeepLocator: []types.ElementLocatorStep{{Type: "element", Selector: "button:nth-of-type(1)"}},
		},
	}
	second := &types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TagName: "BUTTON", Classes: "item", TextContent: "Second", Visible: true,
			DeepLocator: []types.ElementLocatorStep{{Type: "element", Selector: "button:nth-of-type(2)"}},
		},
	}
	denied := &types.Action{
		Type:    types.ActionTypeLeftClick,
		Element: &types.HTMLElement{TagName: "BUTTON", TextContent: "Delete project", Visible: true},
	}

	mustEnqueue(t, crawler, state, []*types.Action{hidden, first, second, denied})
	require.Equal(t, 2, crawler.crawlQueue.Size())

	// A deferred control must not be poisoned in the global unique set. It can
	// be queued later when a parent action makes it visible.
	hidden.Element.Visible = true
	mustEnqueue(t, crawler, state, []*types.Action{hidden})
	require.Equal(t, 3, crawler.crawlQueue.Size())
}

func TestEnqueueNavigationsHonorsPerStateLimit(t *testing.T) {
	crawler := &Crawler{
		logger:        slog.Default(),
		crawlQueue:    queue.NewLinked([]*types.Action{}),
		uniqueActions: make(map[string]struct{}),
		options:       Options{MaxActionsPerState: 1},
	}
	state := &types.PageState{UniqueID: "state-a", Depth: 1}
	actions := []*types.Action{
		{Type: types.ActionTypeLeftClick, Element: &types.HTMLElement{TagName: "BUTTON", TextContent: "First", Visible: true}},
		{Type: types.ActionTypeLeftClick, Element: &types.HTMLElement{TagName: "BUTTON", TextContent: "Second", Visible: true}},
	}
	mustEnqueue(t, crawler, state, actions)
	require.Equal(t, 1, crawler.crawlQueue.Size())
}

func TestPerStateLimitWritesOneCompactTruncationEvent(t *testing.T) {
	journal, err := newActionJournal(filepath.Join(t.TempDir(), "actions.jsonl"))
	require.NoError(t, err)
	crawler := &Crawler{
		logger:        slog.Default(),
		crawlQueue:    queue.NewLinked([]*types.Action{}),
		uniqueActions: make(map[string]struct{}),
		actionJournal: journal,
		options:       Options{MaxActionsPerState: 1},
	}
	state := &types.PageState{UniqueID: "state-a", Depth: 1}
	actions := make([]*types.Action, 100)
	for index := range actions {
		actions[index] = &types.Action{
			Type: types.ActionTypeLeftClick,
			Element: &types.HTMLElement{
				TagName: "BUTTON", TextContent: fmt.Sprintf("Action %d", index), Visible: true,
			},
		}
	}
	mustEnqueue(t, crawler, state, actions)
	require.NoError(t, journal.Close())

	file, err := os.Open(filepath.Join(journal.baseDir, "actions.jsonl"))
	require.NoError(t, err)
	defer file.Close()
	var events []actionJournalEvent
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var event actionJournalEvent
		require.NoError(t, json.Unmarshal(scanner.Bytes(), &event))
		events = append(events, event)
	}
	require.NoError(t, scanner.Err())
	require.Len(t, events, 3)
	require.Equal(t, "queued", events[0].Result)
	require.Equal(t, "per-state action limit reached", events[1].Reason)
	require.Equal(t, 2, events[2].InventoryVersion)
	require.Equal(t, 100, events[2].CandidateActions)
	require.Equal(t, 99, events[2].OmittedActions)
	require.True(t, events[2].InventoryTruncated)
}

func TestEnqueueNavigationsDefersPointerBlockedControlsAndLoadsSafeLinks(t *testing.T) {
	crawler := &Crawler{
		logger:        slog.Default(),
		crawlQueue:    queue.NewLinked([]*types.Action{}),
		uniqueActions: make(map[string]struct{}),
		options: Options{ScopeValidator: func(rawURL string) bool {
			return strings.HasPrefix(rawURL, "https://example.test/")
		}},
	}
	state := &types.PageState{UniqueID: "state-a", Depth: 1}
	blockedButton := &types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TagName: "BUTTON", Visible: true, PointerEventsNone: true,
			TextContent: "Collapsed action",
		},
	}
	blockedLink := &types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TagName: "A", Visible: true, PointerEventsNone: true,
			TextContent: "Dashboard", DocumentURL: "https://example.test/#/home",
			Attributes: map[string]string{"href": "#/dashboard"},
		},
	}

	mustEnqueue(t, crawler, state, []*types.Action{blockedButton, blockedLink})
	require.Equal(t, 1, crawler.crawlQueue.Size())
	queued, err := crawler.crawlQueue.Get()
	require.NoError(t, err)
	require.Equal(t, types.ActionTypeLoadURL, queued.Type)
	require.Equal(t, "https://example.test/#/dashboard", queued.Input)
	require.NotContains(t, crawler.uniqueActions, blockedButton.Hash())
}

func TestLinkFallbackCanonicalizesAbsoluteHashRoute(t *testing.T) {
	crawler := &Crawler{options: Options{ScopeValidator: func(string) bool { return true }}}
	fallback := crawler.linkFallbackAction(&types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TagName:     "A",
			DocumentURL: "https://example.test/#/home",
			Attributes:  map[string]string{"href": "https://example.test#/dashboard"},
		},
	})
	require.NotNil(t, fallback)
	require.Equal(t, "https://example.test/#/dashboard", fallback.Input)
}

func TestDeniedActionCoversURLsElementsAndForms(t *testing.T) {
	require.True(t, isDeniedAction(&types.Action{
		Type:  types.ActionTypeLoadURL,
		Input: "https://example.test/session/logout",
	}))
	require.True(t, isDeniedAction(&types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			Attributes: map[string]string{"data-testid": "remove-member"},
		},
	}))
	require.True(t, isDeniedAction(&types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			Attributes: map[string]string{"aria-label": "Delete project"},
		},
	}))
	require.True(t, isDeniedAction(&types.Action{
		Type: types.ActionTypeFillForm,
		Form: &types.HTMLForm{
			Action: "/billing/pay",
		},
	}))
	require.False(t, isDeniedAction(&types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TextContent: "Open payment settings",
			Attributes:  map[string]string{"href": "/settings/payment"},
		},
	}))
	require.False(t, isDeniedAction(&types.Action{
		Type: types.ActionTypeLeftClick,
		Element: &types.HTMLElement{
			TextContent: "Open menu",
			OuterHTML:   `<button onclick="panel.remove()">Open menu</button>`,
			Attributes:  map[string]string{"onclick": "panel.remove()"},
		},
	}))
}

func mustEnqueue(t *testing.T, crawler *Crawler, state *types.PageState, actions []*types.Action) {
	t.Helper()
	_, err := crawler.enqueueNavigations(state, actions)
	require.NoError(t, err)
}
