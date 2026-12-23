package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/capstone/secure-transfer/internal/agent"
	"github.com/capstone/secure-transfer/internal/manifest"
	"github.com/capstone/secure-transfer/internal/qos"
)

// s2InjectionFlags are the S2 fault-injection options; all are off by default.
type s2InjectionFlags struct {
	faultLog            string
	staleContentFile    string
	staleContentRate    float64
	staleBundleManifest string
	staleBundleFile     string
	staleBundleRate     float64
	metadataTamperField string
	rateLimitBPS        int64
	rateLimitBurst      int64
}

// s2Injections holds what applying the flags opened; close releases it.
type s2Injections struct {
	staleContent *os.File
	staleBundle  *agent.StaleBundle
	limiter      *qos.Limiter
	log          *agent.FaultLog
	files        []*os.File
}

func (s *s2Injections) close() {
	for _, f := range s.files {
		_ = f.Close()
	}
}

func validRate(rate float64) bool { return rate >= 0 && rate <= 1 }

// validate rejects half-configured injections, so a run never believes an
// injection is on while it is off (or the reverse).
func (f s2InjectionFlags) validate() error {
	if !validRate(f.staleContentRate) || !validRate(f.staleBundleRate) {
		return errors.New("S2 injection rates must be within [0,1]")
	}
	if (f.staleContentFile == "") != (f.staleContentRate == 0) {
		return errors.New("-stale-content-file and -stale-content-rate must be set together")
	}
	if (f.staleBundleManifest == "") != (f.staleBundleRate == 0) || (f.staleBundleManifest == "") != (f.staleBundleFile == "") {
		return errors.New("-stale-bundle-manifest, -stale-bundle-file and -stale-bundle-rate must be set together")
	}
	if !agent.ValidMetadataTamperField(f.metadataTamperField) {
		return fmt.Errorf("unsupported -metadata-tamper-field %q", f.metadataTamperField)
	}
	if f.rateLimitBPS < 0 || f.rateLimitBurst < 0 || (f.rateLimitBPS == 0) != (f.rateLimitBurst == 0) {
		return errors.New("-rate-limit-bytes-per-second and -rate-limit-burst-bytes must both be positive or both zero")
	}
	return nil
}

func (f s2InjectionFlags) open(agentID string) (*s2Injections, error) {
	if err := f.validate(); err != nil {
		return nil, err
	}
	out := &s2Injections{}
	fail := func(err error) (*s2Injections, error) { out.close(); return nil, err }
	if f.staleContentFile != "" {
		file, err := os.Open(f.staleContentFile)
		if err != nil {
			return fail(err)
		}
		out.files = append(out.files, file)
		out.staleContent = file
	}
	if f.staleBundleManifest != "" {
		m, err := manifest.Load(f.staleBundleManifest)
		if err != nil {
			return fail(err)
		}
		file, err := os.Open(f.staleBundleFile)
		if err != nil {
			return fail(err)
		}
		out.files = append(out.files, file)
		out.staleBundle = &agent.StaleBundle{Manifest: m, Data: file}
	}
	if f.rateLimitBPS > 0 {
		limiter, err := qos.NewLimiter(f.rateLimitBPS, f.rateLimitBurst)
		if err != nil {
			return fail(err)
		}
		out.limiter = limiter
	}
	if f.faultLog != "" {
		log, file, err := agent.OpenFaultLog(f.faultLog, agentID)
		if err != nil {
			return fail(err)
		}
		out.files = append(out.files, file)
		out.log = log
	}
	return out, nil
}

// apply copies the opened injections into config.
func (s *s2Injections) apply(config *agent.FaultConfig, f s2InjectionFlags) {
	config.StaleContentRate = f.staleContentRate
	if s.staleContent != nil {
		config.StaleContent = s.staleContent
	}
	config.StaleBundleRate = f.staleBundleRate
	config.StaleBundle = s.staleBundle
	config.MetadataTamperField = f.metadataTamperField
	config.RateLimit = s.limiter
	config.Log = s.log
}
