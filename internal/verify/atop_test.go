package verify

import (
	"slices"
	"testing"
)

func TestAtopSameKworker(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"kworker/9:2", "kworker/9:2-mm", true},
		{"kworker/8:1H-kblockd", "kworker/8:1H-events", true},
		{"kworker/u88:1+flush", "kworker/u88:1", true},
		{"kworker/9:2", "kworker/9:3-mm", false},
	} {
		if got := atopSame(c.a, c.b); got != c.want {
			t.Errorf("atopSame(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestAtopNoProcacct(t *testing.T) {
	r := []string{"PRC", "sys", "1.2s", "#tslpi", "900", "no", "procacct"}
	x := []string{"PRC", "sys", "1.2s", "#tslpi", "900", "#exit", "17"}
	if got := atopNoProcacct(r, x); !slices.Equal(got, r) || x[5] != "#exit" {
		t.Errorf("got %q (x %q)", got, x)
	}
	y := []string{"PRC", "sys", "1.2s", "#tslpi", "900", "#exit", "17"}
	if got := atopNoProcacct(y, x); !slices.Equal(got, x) {
		t.Errorf("with accounting: got %q", got)
	}
}
