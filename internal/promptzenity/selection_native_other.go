//go:build darwin || windows

package promptzenity

import (
	"context"
	"errors"
	"fmt"
	"github.com/jfardello/sshx/internal/promptprotocol"
	"github.com/ncruces/zenity"
)

// selectionRows uses unique ordinal prefixes, so even identical display fields
// cannot cause the native library's string result to select a different option.
// Fields have already been canonically escaped by the strict protocol decoder.
func selectionRows(displays []promptprotocol.SelectionDisplay) []string {
	rows := make([]string, len(displays))
	for i, d := range displays {
		rows[i] = fmt.Sprintf("%d. %s | %s | %s | %s", i+1, d.Label, d.Target, d.Backend, d.Collection)
	}
	return rows
}

func (Zenity) Select(ctx context.Context, displays []promptprotocol.SelectionDisplay) (int, bool, error) {
	rows := selectionRows(displays)
	chosen, err := zenity.List("Select one credential. No password is retrieved by this dialog.", rows,
		zenity.Title("sshx local credential selection"), zenity.OKLabel("Select once"), zenity.CancelLabel("Cancel"), zenity.Context(ctx))
	if errors.Is(err, zenity.ErrCanceled) {
		return -1, false, nil
	}
	if err != nil {
		return -1, false, ErrFailed
	}
	if chosen == "" {
		return -1, false, nil
	}
	for i, row := range rows {
		if chosen == row {
			return i, true, nil
		}
	}
	return -1, false, ErrFailed
}
