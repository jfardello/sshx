package format

import (
	"context"
	"errors"
	"io"
)

var (
	ErrTooLarge      = errors.New("age store size limit exceeded")
	ErrInvalidFormat = errors.New("invalid age store format")
	ErrRead          = errors.New("age store read failed")
)

// Read allocates a fixed-size buffer so partially read plaintext is never
// abandoned in a superseded allocation. Callers own the returned buffer.
func Read(ctx context.Context, r io.Reader, limit int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, ErrRead
	}
	data := make([]byte, limit+1)
	n, err := io.ReadFull(contextReader{ctx, r}, data)
	if cancel := ctx.Err(); cancel != nil {
		clear(data)
		return nil, cancel
	}
	switch {
	case n > limit:
		clear(data)
		return nil, ErrTooLarge
	case err == io.EOF || err == io.ErrUnexpectedEOF:
		// The wrapper translates source ErrUnexpectedEOF to a read failure.
		return data[:n:n], nil
	default:
		clear(data)
		return nil, ErrRead
	}
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	for range 100 {
		if err := r.ctx.Err(); err != nil {
			return 0, err
		}
		n, err := r.r.Read(p)
		if err != nil && err != io.EOF {
			err = ErrRead
		}
		if n != 0 || err != nil {
			return n, err
		}
	}
	return 0, ErrRead
}
