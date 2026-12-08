//go:build darwin || windows

package promptzenity

import (
	"strings"
	"testing"

	"github.com/jfardello/sshx/internal/promptprotocol"
)

func TestSelectionRowsCannotAlias(t *testing.T) {
	r := selectRequest(t, 2)
	rows := selectionRows([]promptprotocol.SelectionDisplay{r.Options[0].Display, r.Options[1].Display})
	if rows[0] == rows[1] || !strings.HasPrefix(rows[0], "1. ") || !strings.HasPrefix(rows[1], "2. ") {
		t.Fatal("duplicate display values alias")
	}
	for _, row := range rows {
		if strings.ContainsAny(row, "\n\x1b<>&\u202e") {
			t.Fatal("unsafe row")
		}
	}
}
