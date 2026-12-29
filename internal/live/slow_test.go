package live

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// A sample on a machine in trouble may take longer than the time a request
// has to arrive (the server's ReadTimeout): the caller still gets its answer.
func TestNowSlow(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), SocketName)
	serve(t, path, func(ctx context.Context, _ Request) (Result, error) {
		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-time.After(6 * time.Second):
			return Result{SampleMS: 5}, nil
		}
	})
	if res, err := Now(path, Request{}); err != nil || res.SampleMS != 5 {
		t.Fatalf("%+v %v", res, err)
	}
}
