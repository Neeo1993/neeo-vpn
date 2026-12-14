package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestReportRedactsNestedCredentials(t *testing.T) {
	const raw = `{"outbounds":[{"server":"node.example","Password":"first\"last","accounts":[{"user":"account-marker","pass":"hidden\\suffix"}],"headers":{"Authorization":["header-marker"]}}]}`
	report := NewLogBus(10).FormatDebugReport(StatusSnapshot{}, raw, raw)
	for _, marker := range []string{"first", "last", "account-marker", "hidden", "suffix", "header-marker"} {
		if strings.Contains(report, marker) {
			t.Error("credential fragment in report")
		}
	}
	if strings.Count(report, "node.example") != 2 || !json.Valid([]byte(redactConfig(raw))) {
		t.Fatal("expected readable JSON for both cores")
	}
	if strings.Contains(redactConfig(raw[:len(raw)-1]), "first") {
		t.Fatal("invalid configuration must not be printed")
	}
	if strings.Contains(RedactSecrets("message "+raw), "last") {
		t.Fatal("escaped credential leaked in text log")
	}
}
