package promptzenity

import (
	"context"
	"io"

	"github.com/jfardello/sshx/internal/promptprotocol"
	"github.com/jfardello/sshx/internal/sensitive"
)

// SelectionDialogs is separate from version-1 signing dialogs. Implementations
// return the original displayed index; no display string is a credential ID.
type SelectionDialogs interface {
	Select(context.Context, []promptprotocol.SelectionDisplay) (int, bool, error)
}

func serveSelection(ctx context.Context, input []byte, out io.Writer, dialogs Dialogs) error {
	r, err := promptprotocol.DecodeSelectionRequest(input)
	if err != nil {
		return ErrFailed
	}
	picker, ok := dialogs.(SelectionDialogs)
	if !ok {
		return ErrFailed
	}
	displays := make([]promptprotocol.SelectionDisplay, len(r.Options))
	for i, option := range r.Options {
		displays[i] = option.Display
	}
	index, approved, err := picker.Select(ctx, displays)
	if err != nil || ctx.Err() != nil {
		return ErrFailed
	}
	var token string
	if approved {
		if index < 0 || index >= len(r.Options) {
			return ErrFailed
		}
		token = r.Options[index].Token
	} else if index != -1 {
		return ErrFailed
	}
	response, err := promptprotocol.EncodeSelectionResponse(r, approved, token)
	defer sensitive.Clear(response)
	if err != nil {
		return ErrFailed
	}
	n, err := out.Write(response)
	if err != nil || n != len(response) {
		return ErrFailed
	}
	return nil
}
