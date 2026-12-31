// SPDX-License-Identifier: Apache-2.0

package fipsacvp

import (
	"sync"
	"testing"
)

func TestRunMLKEM1024KAT(t *testing.T) {
	checks := RunMLKEM1024KAT()
	if len(checks) != 3 {
		t.Fatalf("expected 3 FIPS 203 checks, got %d", len(checks))
	}
	for _, c := range checks {
		if !c.Passed {
			t.Errorf("%s failed: %s", c.RuleID, c.Detail)
		}
	}
}

func TestRunMLDSA87KAT(t *testing.T) {
	checks := RunMLDSA87KAT()
	if len(checks) != 3 {
		t.Fatalf("expected 3 FIPS 204 checks, got %d", len(checks))
	}
	for _, c := range checks {
		if !c.Passed {
			t.Errorf("%s failed: %s", c.RuleID, c.Detail)
		}
	}
}

func TestRunSLHDSA256sKAT(t *testing.T) {
	checks := RunSLHDSA256sKAT()
	if len(checks) != 2 {
		t.Fatalf("expected 2 FIPS 205 checks, got %d", len(checks))
	}
	for _, c := range checks {
		if !c.Passed {
			t.Errorf("%s failed: %s", c.RuleID, c.Detail)
		}
	}
}

func TestFullSuiteAndSarif(t *testing.T) {
	rep := RunFullACVPSuite(SuiteOptions{IncludeSLHDSA: false})
	if !rep.Passed || rep.TotalChecks != 6 || rep.PassedChecks != 6 {
		t.Fatalf("unexpected suite status: passed=%v %d/%d", rep.Passed, rep.PassedChecks, rep.TotalChecks)
	}
	if rep.CmVpValidatedModule {
		t.Fatalf("pure-Go SDK must explicitly declare cmvpValidatedModule=false")
	}
	if len(rep.ReportDualHashDigest.CombinedHex) != 256 {
		t.Fatalf("expected 256-hex-char SHA-512||SHA3-512 digest, got %d", len(rep.ReportDualHashDigest.CombinedHex))
	}
	sarif := BuildSarif210(rep)
	if sarif.Version != "2.1.0" || len(sarif.Runs) != 1 || len(sarif.Runs[0].Tool.Driver.Rules) != 6 || len(sarif.Runs[0].Results) != 0 {
		t.Fatalf("invalid SARIF 2.1.0 output: %+v", sarif)
	}
}

func TestSarifEmitsErrorOnFailure(t *testing.T) {
	rep := SuiteReport{
		Passed: false,
		Checks: []CheckResult{{RuleID: "ACVP-FAIL", Standard: "FIPS 204", Algorithm: "ML-DSA-87", Passed: false, Detail: "injected tamper"}},
	}
	sarif := BuildSarif210(rep)
	if len(sarif.Runs[0].Results) != 1 || sarif.Runs[0].Results[0].Level != "error" {
		t.Fatalf("expected 1 SARIF error result, got %+v", sarif.Runs[0].Results)
	}
}

func TestConcurrentRaceSafety(t *testing.T) {
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := RunFullACVPSuite(SuiteOptions{IncludeSLHDSA: false})
			if !r.Passed {
				t.Errorf("concurrent ACVP suite failed")
			}
		}()
	}
	wg.Wait()
}
