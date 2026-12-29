package query

import (
	"testing"

	"clifr/internal/store"
	"clifr/internal/testrec"
)

// A process that exited and is still a zombie when the recording ends: life
// and events have its exit.
func TestZombieExit(t *testing.T) {
	exit, code := int64(1500), 5
	db := testrec.Open(t, nil, &store.Batch{Sample: store.Sample{TS: 1000}, ProcInserts: []store.ProcRow{
		{ID: 101, PID: 10, StartTime: 900, PPID: 1, Comm: "sh", Cmdline: "sh -c x", FirstSeen: 900, Source: "sample"}}},
		&store.Batch{Sample: store.Sample{TS: 2000}, ProcExits: []store.ProcExit{{ID: 101, ExitTS: &exit, ExitCode: &code}}},
		&store.Batch{Sample: store.Sample{TS: 3000}})
	evs, err := Events(db, 950, 4000, nil, map[string]bool{"exit": true})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].TS != 1500 || !evs[0].Exact || evs[0].Detail != "5 after 600ms: sh -c x" {
		t.Errorf("%+v", evs)
	}
}
