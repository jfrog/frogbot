package main

import (
	"errors"
	"fmt"
	"github.com/jfrog/frogbot/v3/autopr"
	"github.com/jfrog/frogbot/v3/utils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	clientTests "github.com/jfrog/jfrog-client-go/utils/tests"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestShouldReportError(t *testing.T) {
	skipped := &autopr.ErrAutoPrSkipped{Reason: "branch exists"}
	assert.False(t, shouldReportError(skipped))
	assert.False(t, shouldReportError(fmt.Errorf("wrapped: %w", skipped)))
	assert.True(t, shouldReportError(errors.New("real failure")))
	assert.False(t, shouldReportError(nil))
}

var IntegrationTestPackages = []string{
	"github.com/jfrog/frogbot/v3",
	"github.com/jfrog/frogbot/v3/scanrepository",
	"github.com/jfrog/frogbot/v3/scanpullrequest",
}

func TestUnitTests(t *testing.T) {
	packages := clientTests.GetTestPackages("./...")
	for _, integrationPackage := range IntegrationTestPackages {
		packages = clientTests.ExcludeTestsPackage(packages, integrationPackage)
	}
	log.Info("Running Unit tests on the following packages:\n", strings.Join(packages, "\n"))
	assert.NoError(t, clientTests.RunTests(packages, false))
}

func TestVersion(t *testing.T) {
	originalStdout := os.Stdout
	r, w, _ := os.Pipe()
	defer func() {
		os.Stdout = originalStdout
	}()
	os.Stdout = w

	os.Args = []string{"frogbot", "--version"}
	main()

	assert.NoError(t, w.Close())
	out, err := io.ReadAll(r)
	assert.NoError(t, err)
	expectedVersion := fmt.Sprintf("Frogbot version %s", utils.FrogbotVersion)
	assert.Equal(t, expectedVersion, strings.TrimSpace(string(out)))
}

func TestMapSkipChecksumVerificationEnv(t *testing.T) {
	testCases := []struct {
		name          string
		frogbotValue  string
		cliValue      string
		cliValueSet   bool
		expectedValue string
		expectedSet   bool
	}{
		{name: "frogbot var unset", expectedSet: false},
		{name: "frogbot var 1", frogbotValue: "1", expectedValue: "true", expectedSet: true},
		{name: "frogbot var true", frogbotValue: "true", expectedValue: "true", expectedSet: true},
		{name: "frogbot var false", frogbotValue: "false", expectedSet: false},
		{name: "frogbot var invalid", frogbotValue: "yes please", expectedSet: false},
		{name: "cli var already set is kept", frogbotValue: "1", cliValue: "false", cliValueSet: true, expectedValue: "false", expectedSet: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(utils.FrogbotInsecureSkipChecksumVerificationEnv, tc.frogbotValue)
			if tc.cliValueSet {
				t.Setenv(utils.JfrogCliSkipDependenciesChecksumVerificationEnv, tc.cliValue)
			} else {
				assert.NoError(t, os.Unsetenv(utils.JfrogCliSkipDependenciesChecksumVerificationEnv))
			}
			restore, err := mapSkipChecksumVerificationEnv()
			assert.NoError(t, err)
			value, set := os.LookupEnv(utils.JfrogCliSkipDependenciesChecksumVerificationEnv)
			assert.Equal(t, tc.expectedSet, set)
			assert.Equal(t, tc.expectedValue, value)
			assert.NoError(t, restore())
			_, set = os.LookupEnv(utils.JfrogCliSkipDependenciesChecksumVerificationEnv)
			assert.Equal(t, tc.cliValueSet, set)
		})
	}
}
