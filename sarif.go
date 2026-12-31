// SPDX-License-Identifier: Apache-2.0

package fipsacvp

import "fmt"

// SarifLog models an OASIS SARIF 2.1.0 verification report.
type SarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SarifRun `json:"runs"`
}

type SarifRun struct {
	Tool    SarifTool     `json:"tool"`
	Results []SarifResult `json:"results"`
}

type SarifTool struct {
	Driver SarifDriver `json:"driver"`
}

type SarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []SarifRule `json:"rules"`
}

type SarifRule struct {
	ID               string          `json:"id"`
	ShortDescription SarifMessage    `json:"shortDescription"`
	Properties       map[string]any  `json:"properties,omitempty"`
}

type SarifResult struct {
	RuleID  string       `json:"ruleId"`
	Level   string       `json:"level"`
	Message SarifMessage `json:"message"`
}

type SarifMessage struct {
	Text string `json:"text"`
}

// BuildSarif210 converts a SuiteReport into an OASIS SARIF 2.1.0 JSON log.
func BuildSarif210(report SuiteReport) SarifLog {
	rules := make([]SarifRule, 0, len(report.Checks))
	results := make([]SarifResult, 0, len(report.Checks))
	for _, c := range report.Checks {
		rules = append(rules, SarifRule{
			ID:               c.RuleID,
			ShortDescription: SarifMessage{Text: fmt.Sprintf("%s %s KAT & negative boundary check", c.Standard, c.Algorithm)},
			Properties:       map[string]any{"tags": []string{"pqc", "fips", "acvp", c.Algorithm}},
		})
		if !c.Passed {
			results = append(results, SarifResult{
				RuleID:  c.RuleID,
				Level:   "error",
				Message: SarifMessage{Text: fmt.Sprintf("[%s] %s FAILED: %s", c.Standard, c.Algorithm, c.Detail)},
			})
		}
	}
	return SarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []SarifRun{{
			Tool: SarifTool{
				Driver: SarifDriver{
					Name:           "syzygy-fips-acvp-go",
					Version:        Version,
					InformationURI: "https://syzygy-pqc.eu/?dealroom=commercial",
					Rules:          rules,
				},
			},
			Results: results,
		}},
	}
}
