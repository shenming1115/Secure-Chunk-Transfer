package preflight

import (
	"errors"
	"math"
	"testing"
)

func TestVolumeBudgetsSumOnlySharedVolume(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(map[bool]string{false: "separate", true: "shared"}[shared], func(t *testing.T) {
			r := Report{}
			id := func(p string) (string, error) {
				if shared {
					return "volume-a", nil
				}
				return p, nil
			}
			free := func(string) (uint64, error) { return 100, nil }
			groupedSpaceWith(&r, "receiver", []spaceBudget{{"destination_space", "dest", 60}, {"history_space", "history", 60}}, id, free)
			r.finish()
			if shared {
				if r.Status != "blocked" || len(r.Checks) != 2 || *r.Checks[0].RequiredBytes != 120 {
					t.Fatalf("shared budget undercount: %+v", r)
				}
			} else {
				if !r.Ready || *r.Checks[0].RequiredBytes != 60 || *r.Checks[1].RequiredBytes != 60 {
					t.Fatalf("distinct budget falsely combined: %+v", r)
				}
			}
		})
	}
}
func TestUnknownVolumeCannotPass(t *testing.T) {
	r := Report{}
	groupedSpaceWith(&r, "receiver", []spaceBudget{{"history_space", "history", 60}}, func(string) (string, error) { return "", errors.New("unavailable") }, func(string) (uint64, error) { return 100, nil })
	r.finish()
	if r.Ready || r.Status != "inconclusive" || r.Checks[0].Code != "volume_identity_unavailable" {
		t.Fatalf("unknown became ready: %+v", r)
	}
}
func TestVolumeBudgetOverflowCannotPass(t *testing.T) {
	r := Report{}
	groupedSpaceWith(&r, "receiver", []spaceBudget{{"destination_space", "dest", math.MaxUint64}, {"history_space", "history", 1}}, func(string) (string, error) { return "shared", nil }, func(string) (uint64, error) { return math.MaxUint64, nil })
	r.finish()
	if r.Ready || r.Status != "blocked" {
		t.Fatalf("overflow became ready: %+v", r)
	}
}
