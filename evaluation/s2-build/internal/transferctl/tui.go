package transferctl

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"
)

type TUIConfig struct {
	View            View
	RefreshInterval time.Duration
	NoColor         bool
	Width, Height   int
}

func Run(ctx context.Context, monitor *Monitor, input io.Reader, output io.Writer, cfg TUIConfig) error {
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 2 * time.Second
	}
	if cfg.Width <= 0 {
		cfg.Width = 120
	}
	if cfg.Height <= 0 {
		cfg.Height = 36
	}
	restore, _ := enableTerminalMode(input, output)
	defer restore()
	defer fmt.Fprint(output, "\x1b[?25h\x1b[0m\n")
	keys := make(chan byte, 16)
	go readKeys(input, keys)
	if cfg.View < OverviewView || cfg.View > EvidenceViewTab {
		cfg.View = OverviewView
	}
	state := UIState{View: cfg.View}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	snapshot := monitor.Snapshot()
	updates := make(chan Snapshot, 1)
	refreshing := false
	refresh := func() {
		if refreshing {
			return
		}
		refreshing = true
		go func() {
			s := monitor.Refresh(ctx)
			select {
			case updates <- s:
			case <-ctx.Done():
			}
		}()
	}
	refresh()
	render := func() {
		fmt.Fprint(output, "\x1b[?25l\x1b[2J\x1b[H", Render(snapshot, state, cfg.Width, cfg.Height, cfg.NoColor))
	}
	render()
	ticker := time.NewTicker(cfg.RefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			refresh()
		case snapshot = <-updates:
			refreshing = false
			render()
		case key, ok := <-keys:
			if !ok {
				return nil
			}
			if state.FilterMode {
				if key == '\r' || key == '\n' {
					state.FilterMode = false
				} else if key == 8 || key == 127 {
					if len(state.Filter) > 0 {
						state.Filter = state.Filter[:len(state.Filter)-1]
					}
				} else if key == 27 {
					state.FilterMode = false
				} else if key >= 32 && key < 127 {
					state.Filter += string(key)
				}
				render()
				continue
			}
			switch key {
			case 'q', 'Q', 3:
				return nil
			case '1', '2', '3', '4', '5':
				if key == '4' {
					state.InspectEvent = state.View == EventsView
					state.EventSelected = state.Selected
				}
				state.View = View(key - '0')
				state.Help = false
				state.Selected = 0
				if state.View == EventsView {
					state.Selected = max(0, len(filteredEvents(snapshot.Events, state.Filter))-1)
				}
			case 'j', 'J':
				state.Selected++
			case 'k', 'K':
				if state.Selected > 0 {
					state.Selected--
				}
			case '/':
				state.FilterMode = true
			case 'h', 'H':
				state.Help = !state.Help
			case 'r', 'R':
				refresh()
			}
			render()
		}
	}
}

func readKeys(reader io.Reader, keys chan<- byte) {
	defer close(keys)
	buf := make([]byte, 1)
	escape, bracket := false, false
	for {
		n, err := reader.Read(buf)
		if n > 0 {
			key := buf[0]
			if bracket {
				bracket, escape = false, false
				if key == 'A' {
					keys <- 'k'
					continue
				}
				if key == 'B' {
					keys <- 'j'
					continue
				}
				keys <- 27
				keys <- '['
			} else if escape {
				escape = false
				if key == '[' {
					bracket = true
					continue
				}
				keys <- 27
			} else if key == 27 {
				escape = true
				continue
			}
			keys <- key
		}
		if err != nil {
			return
		}
	}
}

func RenderOnce(monitor *Monitor, cfg TUIConfig) string {
	snapshot := monitor.Refresh(context.Background())
	return strings.TrimSpace(Render(snapshot, UIState{View: cfg.View}, cfg.Width, cfg.Height, true)) + "\n"
}
