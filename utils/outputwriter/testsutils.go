package outputwriter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	// Used for tests that are outside the outputwriter package.
	TestMessagesDir = filepath.Join("..", "testdata", "messages")
	// Used for tests that are inside the outputwriter package.
	testMessagesDir       = filepath.Join("..", TestMessagesDir)
	testReviewCommentDir  = filepath.Join(testMessagesDir, "reviewcomment")
	testSummaryCommentDir = filepath.Join(testMessagesDir, "summarycomment")

	// The scan results link embeds a hash of the uploaded results and a timestamped artifact name,
	// so it changes on every run and cannot be stored in a golden file.
	// The simplified rendering must be matched first, since it contains the standard one.
	vulnerabilityDetailsHeaderPrefix = "<details><summary><b>[ "
	commentFooterSeparator           = "\n---\n<div align='center'>"
	summaryCounterLinePrefixes       = []string{"- Frogbot scanned for vulnerabilities and found", "| **Software Composition Analysis**"}

	scanResultsLinkTitlePatterns = []*regexp.Regexp{
		scanResultsLinkTitlePattern(&SimplifiedOutput{}),
		scanResultsLinkTitlePattern(&StandardOutput{}),
	}
)

// scanResultsLinkTitlePattern matches the scan results link title as the given writer renders it,
// with any URL.
func scanResultsLinkTitlePattern(writer OutputWriter) *regexp.Regexp {
	const urlPlaceholder = "\x00"
	title := writer.MarkAsTitle(MarkAsLink(scanResultsLinkText, urlPlaceholder), 3)
	return regexp.MustCompile("\n" + strings.Replace(regexp.QuoteMeta(title), urlPlaceholder, `[^)]*`, 1))
}

type OutputTestCase struct {
	name               string
	writer             OutputWriter
	expectedOutputPath []string
	expectedOutput     []string
}

type TestBodyResponse struct {
	Body string `json:"body"`
}

func GetExpectedTestCaseOutput(t *testing.T, testCase OutputTestCase) []string {
	if len(testCase.expectedOutputPath) > 0 {
		content := make([]string, len(testCase.expectedOutputPath))
		for i, path := range testCase.expectedOutputPath {
			content[i] = GetOutputFromFile(t, path)
		}
		return content
	}
	return testCase.expectedOutput
}

func GetExpectedTestOutput(t *testing.T, testCase OutputTestCase) string {
	out := GetExpectedTestCaseOutput(t, testCase)
	require.Len(t, out, 1)
	return out[0]
}

func GetOutputFromFile(t *testing.T, filePath string) string {
	//#nosec G304 -- test helper; filePath is fixture paths supplied by tests.
	content, err := os.ReadFile(filePath)
	assert.NoError(t, err)
	return strings.ReplaceAll(string(content), "\r\n", "\n")
}

func GetJsonBodyOutputFromFile(t *testing.T, filePath string) []byte {
	bodyRes := TestBodyResponse{Body: GetOutputFromFile(t, filePath)}
	bytes, err := json.Marshal(bodyRes)
	assert.NoError(t, err)
	return bytes
}

// AssertJsonBodyEqualIgnoringAdditionalVulnerabilities compares a comment creation payload against the expected one,
// like assert.JSONEq, except that vulnerabilities which are not part of the expected body are ignored.
// Vulnerability databases keep adding advisories to the same dependencies, so golden files that list every
// vulnerability of a dependency would otherwise need updating each time.
// The rows and details of the additional vulnerabilities are removed from the actual body, and the vulnerability
// counters of its scan summary are taken from the expected body, since they count the additional ones too.
// Everything else, including the content of the expected vulnerabilities, is compared as is.
func AssertJsonBodyEqualIgnoringAdditionalVulnerabilities(t *testing.T, expectedPayload, actualPayload []byte) {
	var expected, actual TestBodyResponse
	require.NoError(t, json.Unmarshal(expectedPayload, &expected))
	require.NoError(t, json.Unmarshal(actualPayload, &actual))

	expectedIds := make(map[string]bool)
	for _, line := range strings.Split(expected.Body, "\n") {
		if id := vulnerabilityTableRowId(line); id != "" {
			expectedIds[id] = true
		}
	}
	expectedSummaryLines := make(map[string]string)
	for _, line := range strings.Split(expected.Body, "\n") {
		if prefix := summaryCounterLinePrefix(line); prefix != "" {
			expectedSummaryLines[prefix] = line
		}
	}

	// Table rows and summary counters.
	var lines []string
	for _, line := range strings.Split(actual.Body, "\n") {
		if id := vulnerabilityTableRowId(line); id != "" && !expectedIds[id] {
			continue
		}
		if prefix := summaryCounterLinePrefix(line); prefix != "" {
			if expectedLine, ok := expectedSummaryLines[prefix]; ok {
				line = expectedLine
			}
		}
		lines = append(lines, line)
	}

	// Details sections. Each starts with a header and the last one is followed by the comment footer.
	parts := strings.Split(strings.Join(lines, "\n"), vulnerabilityDetailsHeaderPrefix)
	filtered := parts[0]
	for i, part := range parts[1:] {
		footer := ""
		if i == len(parts)-2 {
			if footerIndex := strings.LastIndex(part, commentFooterSeparator); footerIndex >= 0 {
				part, footer = part[:footerIndex], part[footerIndex:]
			}
		}
		if id, _, _ := strings.Cut(part, " ]"); expectedIds[id] {
			filtered += vulnerabilityDetailsHeaderPrefix + part
		}
		filtered += footer
	}
	actual.Body = filtered

	filteredPayload, err := json.Marshal(actual)
	require.NoError(t, err)
	assert.JSONEq(t, string(expectedPayload), string(filteredPayload))
}

// A row of the vulnerabilities table starts with the severity icon, as opposed to the header and separator rows.
// Returns the vulnerability ID of the row, or an empty string if the line is not such a row.
func vulnerabilityTableRowId(line string) string {
	if !strings.HasPrefix(line, "| ![") {
		return ""
	}
	cells := strings.Split(line, " | ")
	if len(cells) < 2 {
		return ""
	}
	return strings.TrimSpace(cells[1])
}

// Returns a prefix identifying the scan summary lines that count the vulnerabilities, or an empty string for other lines.
func summaryCounterLinePrefix(line string) string {
	for _, prefix := range summaryCounterLinePrefixes {
		if strings.HasPrefix(line, prefix) {
			return prefix
		}
	}
	return ""
}

// NormalizeJsonBodyLineEndings rewrites CRLF to LF in the body of a comment creation payload.
// Issue descriptions served by the platform sometimes carry CRLF, while the golden files they are
// compared against are read through GetOutputFromFile, which normalizes them away.
func NormalizeJsonBodyLineEndings(t *testing.T, payload []byte) []byte {
	var bodyRes TestBodyResponse
	require.NoError(t, json.Unmarshal(payload, &bodyRes))
	bodyRes.Body = strings.ReplaceAll(strings.ReplaceAll(bodyRes.Body, "\r\n", "\n"), "\r", "\n")
	normalized, err := json.Marshal(bodyRes)
	require.NoError(t, err)
	return normalized
}

// StripScanResultsLinkFromJsonBody removes the scan results platform link title from the body of a
// comment creation payload, so that the rest of the body can be compared against a golden file.
// It reports whether such a link was present.
func StripScanResultsLinkFromJsonBody(t *testing.T, payload []byte) (stripped []byte, found bool) {
	var bodyRes TestBodyResponse
	require.NoError(t, json.Unmarshal(payload, &bodyRes))
	for _, pattern := range scanResultsLinkTitlePatterns {
		if !pattern.MatchString(bodyRes.Body) {
			continue
		}
		bodyRes.Body = pattern.ReplaceAllString(bodyRes.Body, "")
		stripped, err := json.Marshal(bodyRes)
		require.NoError(t, err)
		return stripped, true
	}
	return payload, false
}
