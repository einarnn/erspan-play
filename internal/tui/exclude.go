package tui

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"

	"erspan-generator/internal/macfilter"
)

type editorDoneMsg struct{ err error }

// excludeSelected opens a prompt to exclude the selected asset's MAC,
// pre-filled so that it can be trimmed to a prefix.
func (m *Model) excludeSelected() tea.Cmd {
	as := m.visibleAssets()
	if m.assetList.cur >= len(as) {
		m.fail(errors.New("no asset selected"))
		return nil
	}
	a := as[m.assetList.cur]
	if a.MAC == "" {
		m.fail(fmt.Errorf("%s has no MAC: it is only seen through router %s", a.Key, a.Behind))
		return nil
	}
	return m.exclPrompt(promptExclAdd, overlayNone, a.MAC)
}

func (m *Model) exclPrompt(kind promptKind, back overlay, value string) tea.Cmd {
	m.overlay, m.prompt, m.promptBack = overlayPrompt, kind, back
	m.input.SetValue(value)
	m.input.CursorEnd()
	return m.input.Focus()
}

func (m *Model) openExclusions() {
	f, err := m.ctl.MACExclusions()
	if err != nil {
		m.fail(err)
		return
	}
	_, m.exclWarns = f.List()
	m.excl, m.overlay = f, overlayExclude
	m.exclList.clamp(len(f.Entries()), m.exclRows())
}

// updateExclusions applies edit to the exclusion file through the
// controller (which re-reads it first, saves it and purges the inventory),
// and refreshes the view.
func (m *Model) updateExclusions(edit func(*macfilter.File) error, done string) bool {
	f, warns, err := m.ctl.UpdateMACExclusions(edit)
	if err != nil {
		m.fail(err)
		return false
	}
	m.excl, m.exclWarns = f, warns
	m.exclList.clamp(len(f.Entries()), m.exclRows())
	m.info(done)
	m.poll()
	return true
}

// byText finds an entry the user picked in the file as re-read, so that an
// edit made outside the TUI in the meantime is not clobbered.
func byText(f *macfilter.File, e string) (int, error) {
	if i := slices.Index(f.Entries(), e); i >= 0 {
		return i, nil
	}
	return 0, fmt.Errorf("%q is no longer in %s (changed on disk?)", e, f.Path)
}

// exclPromptDone applies an add or edit prompt.
func (m *Model) exclPromptDone(v string) {
	c, err := macfilter.ParseEntry(v)
	if err != nil {
		m.fail(err)
		return
	}
	if m.prompt == promptExclAdd {
		m.updateExclusions(func(f *macfilter.File) error { return f.Add(c) }, "excluded "+c+" (saved to "+m.exclPath()+")")
		return
	}
	old := m.excl.Entries()[m.exclList.cur]
	m.updateExclusions(func(f *macfilter.File) error {
		i, err := byText(f, old)
		if err != nil {
			return err
		}
		return f.Replace(i, c)
	}, old+" → "+c)
}

func (m *Model) exclPath() string {
	if m.excl != nil {
		return m.excl.Path
	}
	if f, err := m.ctl.MACExclusions(); err == nil {
		return f.Path
	}
	return "?"
}

func (m *Model) exclRows() int { return max(1, m.bodyHeight()-6-len(m.exclWarns)) } // border, title, path, blank

func (m *Model) exclKey(key string) (tea.Model, tea.Cmd) {
	es := m.excl.Entries()
	switch key {
	case "esc", "q":
		m.overlay = overlayNone
	case "a":
		return m, m.exclPrompt(promptExclAdd, overlayExclude, "")
	case "enter", "e":
		if len(es) > 0 {
			return m, m.exclPrompt(promptExclEdit, overlayExclude, es[m.exclList.cur])
		}
	case "d", "delete", "backspace":
		if len(es) > 0 {
			e := es[m.exclList.cur]
			m.updateExclusions(func(f *macfilter.File) error {
				i, err := byText(f, e)
				if err != nil {
					return err
				}
				return f.Delete(i)
			}, "removed "+e)
		}
	case "E":
		return m, m.openEditor()
	default:
		m.exclList.move(key, len(es), m.exclRows())
	}
	return m, nil
}

// openEditor hands the file to $VISUAL / $EDITOR (vi if neither is set);
// it is re-read when the editor exits.
func (m *Model) openEditor() tea.Cmd {
	if !m.excl.Exists && !m.updateExclusions(func(*macfilter.File) error { return nil }, "") { // write the seed
		return nil
	}
	ed := strings.Fields(cmp.Or(os.Getenv("VISUAL"), os.Getenv("EDITOR"), "vi"))
	c := exec.Command(ed[0], append(ed[1:], m.excl.Path)...)
	return tea.ExecProcess(c, func(err error) tea.Msg { return editorDoneMsg{err} })
}

func (m *Model) editorDone(err error) {
	if err != nil {
		m.fail(fmt.Errorf("editor: %w", err))
		return
	}
	m.updateExclusions(nil, "reloaded "+m.excl.Path)
}

func (m *Model) exclView(h int) string {
	es := m.excl.Entries()
	rows := m.exclRows()
	state := ""
	if !m.excl.Exists {
		state = " (not created yet: showing the seed)"
	}
	lines := []string{dim.Render(m.excl.Path + state), ""}
	if len(es) == 0 {
		lines = append(lines, dim.Render("(empty: a to add)"))
	}
	m.exclList.clamp(len(es), rows)
	for i := m.exclList.top; i < len(es) && i < m.exclList.top+rows; i++ {
		l := es[i]
		if i == m.exclList.cur {
			l = selected.Render(l)
		}
		lines = append(lines, l)
	}
	if len(m.exclWarns) > 0 {
		lines = append(lines, "")
		for _, w := range m.exclWarns {
			lines = append(lines, errStyle.Render("invalid, ignored: "+w))
		}
	}
	return box(focusPane, "MAC exclusions: left out of the asset inventory", lines, m.width, h)
}
