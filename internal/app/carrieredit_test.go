package app

import (
	"testing"
	"time"

	"github.com/freesbc/freesbc/internal/admin"
)

// A carrier added with Apply is loaded by the running process, which the
// edit returning nil says (exit 0).
func TestCarrierAddApplyOnRunningProcess(t *testing.T) {
	a := startRunningApp(t, nil)
	a.wait(t, func(st admin.StatusResponse) bool { return st.Reload.Watching })
	host := "192.0.2.10"
	res, err := CarrierAdd(EditOptions{Path: a.path, Apply: &RuntimeOptions{Socket: a.sock, Timeout: 5 * time.Second, Wait: 10 * time.Second}},
		"lab", CarrierFlags{Host: &host})
	if err != nil || !res.Written || res.Reload.Class != ReloadHot || !res.Reload.Apply.Applied {
		t.Fatalf("%+v %+v, %v", res, res.Reload.Apply, err)
	}
}
