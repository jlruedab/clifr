package verify

import (
	"strings"
	"testing"
)

// TestCompareLslocks: a size read at another moment is churn, even when it
// widens the SIZE column; a size on one side only is a difference.
func TestCompareLslocks(t *testing.T) {
	real := "" +
		"COMMAND           PID  TYPE  SIZE MODE  M START END PATH\n" +
		"cron              688 FLOCK    4B WRITE 0     0   0 /run/crond.pid\n" +
		"atop              751 POSIX 71.7K READ  0     0   0 /run/pacct_shadow.d/0000000000.paf\n" +
		"snapd             712 FLOCK   12B WRITE 0     0   0 /var/lib/snapd/state.lock\n"
	recon := "" +
		"COMMAND           PID  TYPE SIZE MODE  M START END PATH\n" +
		"cron              688 FLOCK   4B WRITE 0     0   0 /run/crond.pid\n" +
		"atop              751 POSIX  68K READ  0     0   0 /run/pacct_shadow.d/0000000000.paf\n" +
		"snapd             712 FLOCK      WRITE 0     0   0 /var/lib/snapd/state.lock\n"
	res := newResult("lslocks")
	compareLslocks(&res, "lslocks", real, recon)
	if res.Real != 4 || res.Matched != 4 || res.Exact != 2 || res.ChurnChanged != 1 || res.FieldDiffs["size"] != 1 {
		t.Errorf("got real %d matched %d exact %d churn %d size %d: %v", res.Real, res.Matched, res.Exact,
			res.ChurnChanged, res.FieldDiffs["size"], res.Examples)
	}
	res = newResult("lslocks")
	compareLslocks(&res, "lslocks", real, strings.Replace(recon, "cron              688", "crond             688", 1))
	if res.Matched != 3 || res.Missing != 1 || res.Extra != 1 {
		t.Errorf("another command: matched %d missing %d extra %d", res.Matched, res.Missing, res.Extra)
	}
}
