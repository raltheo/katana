package crawler

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/projectdiscovery/katana/pkg/engine/headless/browser"
)

// actionWatchdogGrace is how long an action may outlive MaxActionRuntime,
// which its context already enforces on every well-behaved call.
var actionWatchdogGrace = 15 * time.Second

// startActionWatchdog guards one action against calls that ignore its context.
// Past the runtime limit plus a grace period it saves the goroutine stacks next
// to the action journal, to show what was blocked, and cuts the connection of
// the page so the action returns. The returned function stops the guard and
// reports whether it had to intervene.
func (c *Crawler) startActionWatchdog(page *browser.BrowserPage) func() bool {
	finished := make(chan struct{})
	timer := time.AfterFunc(c.options.MaxActionRuntime+actionWatchdogGrace, func() {
		defer close(finished)
		c.saveBlockedStacks()
		page.Abort()
	})
	return func() bool {
		if timer.Stop() {
			return false
		}
		<-finished
		return true
	}
}

func (c *Crawler) saveBlockedStacks() {
	c.logger.Warn("Action blocked past its runtime limit, reopening its page")
	if c.options.ActionLogFile == "" {
		return
	}
	stacks := make([]byte, 4<<20)
	stacks = stacks[:runtime.Stack(stacks, true)]
	path := filepath.Join(filepath.Dir(c.options.ActionLogFile),
		fmt.Sprintf("blocked-action-%s.txt", time.Now().UTC().Format("20060102T150405")))
	if err := os.WriteFile(path, stacks, 0600); err != nil {
		c.logger.Warn("Could not save blocked action stacks", slog.String("error", err.Error()))
	}
}
