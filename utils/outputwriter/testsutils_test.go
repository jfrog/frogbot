package outputwriter

import (
	"encoding/json"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAssertJsonBodyEqualIgnoringAdditionalVulnerabilities(t *testing.T) {
	body := func(descriptionSuffix string, ids ...string) []byte {
		content := "[comment]: <> (FrogbotReviewComment)\n\n## 📗 Scan Summary\n- Frogbot scanned for vulnerabilities and found " + strconv.Itoa(len(ids)) + " issues\n\n" +
			"| Scan Category | Status | Security Issues |\n| --- | --- | --- |\n| **Software Composition Analysis** | ✅ Done | <details><summary><b>" + strconv.Itoa(len(ids)) + " Issues Found</b></summary></details> |\n| **Secrets** | ✅ Done | - |\n\n" +
			"| Severity | ID | Contextual Analysis |\n| :-: | :-: | :-: |\n"
		for _, id := range ids {
			content += "| ![high](icon.png)<br>    High | " + id + " | Not Covered |\n"
		}
		content += "\n### 🔖 Details\n\n\n"
		for _, id := range ids {
			content += "<details><summary><b>[ " + id + " ] pkg 1.0.0</b></summary>\n\ndetails of " + id + descriptionSuffix + "<br></details>\n\n"
		}
		content += "\n---\n<div align='center'>\n\nfooter\n\n</div>\n"
		payload, err := json.Marshal(TestBodyResponse{Body: content})
		require.NoError(t, err)
		return payload
	}
	failsToMatch := func(expected, actual []byte) bool {
		mockT := new(testing.T)
		AssertJsonBodyEqualIgnoringAdditionalVulnerabilities(mockT, expected, actual)
		return mockT.Failed()
	}

	expected := body("", "CVE-1", "CVE-2")

	// Identical bodies match.
	assert.False(t, failsToMatch(expected, body("", "CVE-1", "CVE-2")))
	// Additional vulnerabilities, wherever they are in the table, are ignored.
	assert.False(t, failsToMatch(expected, body("", "GHSA-0", "CVE-1", "GHSA-3", "CVE-2", "CVE-4")))
	// A missing expected vulnerability is reported.
	assert.True(t, failsToMatch(expected, body("", "CVE-1")))
	// A difference in the content of an expected vulnerability is reported.
	assert.True(t, failsToMatch(expected, body(" changed", "CVE-1", "GHSA-3", "CVE-2")))
}
