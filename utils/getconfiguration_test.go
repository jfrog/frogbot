package utils

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/require"

	"github.com/jfrog/frogbot/v3/testdata"

	"github.com/jfrog/froggit-go/vcsclient"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-client-go/xsc/services"

	"github.com/jfrog/froggit-go/vcsutils"
	"github.com/stretchr/testify/assert"
)

var (
	configProfileFile = filepath.Join("..", "testdata", "configprofile", "configProfileExample.json")
)

func TestExtractJFrogCredentialsFromEnvs(t *testing.T) {
	defer func() {
		assert.NoError(t, SanitizeEnv())
	}()
	SetEnvAndAssert(t, map[string]string{
		JFrogUrlEnv:      "",
		JFrogTokenEnv:    "",
		JFrogUserEnv:     "",
		JFrogPasswordEnv: "",
	})
	// No platform URL
	_, err := extractJFrogCredentialsFromEnvs()
	assert.EqualError(t, err, "JF_URL or JF_XRAY_URL and JF_ARTIFACTORY_URL environment variables are missing")

	SetEnvAndAssert(t, map[string]string{JFrogUrlEnv: "http://127.0.0.1:8081"})
	// No any authentication method
	_, err = extractJFrogCredentialsFromEnvs()
	assert.EqualError(t, err, "JF_USER and JF_PASSWORD or JF_ACCESS_TOKEN environment variables are missing")

	// Access token only, no username and password
	SetEnvAndAssert(t, map[string]string{
		JFrogUrlEnv:      "http://127.0.0.1:8081",
		JFrogUserEnv:     "",
		JFrogPasswordEnv: "",
		JFrogTokenEnv:    "token",
	})
	server, err := extractJFrogCredentialsFromEnvs()
	assert.NoError(t, err)
	assert.Equal(t, "token", server.AccessToken)
	assert.Empty(t, server.User)
	assert.Empty(t, server.Password)

	SetEnvAndAssert(t, map[string]string{
		JFrogUrlEnv:   "http://127.0.0.1:8081",
		JFrogUserEnv:  "admin",
		JFrogTokenEnv: "",
	})
	// Username with no password
	_, err = extractJFrogCredentialsFromEnvs()
	assert.EqualError(t, err, "JF_USER and JF_PASSWORD or JF_ACCESS_TOKEN environment variables are missing")

	// Username and password
	SetEnvAndAssert(t, map[string]string{
		JFrogUrlEnv:      "http://127.0.0.1:8081",
		JFrogUserEnv:     "admin",
		JFrogPasswordEnv: "password",
	})
	server, err = extractJFrogCredentialsFromEnvs()
	assert.NoError(t, err)
	assert.Equal(t, "admin", server.User)
	assert.Equal(t, "password", server.Password)
	assert.Empty(t, server.AccessToken)

	// Both access token and username/password set - access token takes precedence
	SetEnvAndAssert(t, map[string]string{
		JFrogUrlEnv:      "http://127.0.0.1:8081",
		JFrogUserEnv:     "admin",
		JFrogPasswordEnv: "password",
		JFrogTokenEnv:    "token",
	})
	server, err = extractJFrogCredentialsFromEnvs()
	assert.NoError(t, err)
	assert.Equal(t, "token", server.AccessToken)
	assert.Empty(t, server.User)
	assert.Empty(t, server.Password)
}

// Test extraction of env params in ScanPullRequest command
// Pull request ID is not the default, which means we don't have branches related variables defined.
func TestExtractParamsFromEnvPlatformScanPullRequest(t *testing.T) {
	SetEnvAndAssert(t, map[string]string{
		JFrogUrlEnv:             "http://127.0.0.1:8081",
		JFrogTokenEnv:           "token",
		GitProvider:             string(BitbucketServer),
		GitRepoOwnerEnv:         "jfrog",
		GitRepoEnv:              "frogbot",
		GitTokenEnv:             "123456789",
		GitPullRequestIDEnv:     "1",
		GitBitBucketUsernameEnv: "bbuser",
	})
	extractAndAssertParamsFromEnv(t, true, ScanPullRequest)
}

// Test extraction in ScanRepository command
// Pull request ID's default is 0, which means we will have branches related variables.
func TestExtractParamsFromEnvPlatformScanRepository(t *testing.T) {
	SetEnvAndAssert(t, map[string]string{
		JFrogUrlEnv:             "http://127.0.0.1:8081",
		JFrogTokenEnv:           "token",
		GitProvider:             string(BitbucketServer),
		GitRepoOwnerEnv:         "jfrog",
		GitRepoEnv:              "frogbot",
		GitTokenEnv:             "123456789",
		GitBaseBranchEnv:        "dev",
		GitBitBucketUsernameEnv: "bbuser",
	})
	extractAndAssertParamsFromEnv(t, true, ScanRepository)
}

func TestExtractParamsFromEnvArtifactoryXray(t *testing.T) {
	SetEnvAndAssert(t, map[string]string{
		JFrogUrlEnv:             "",
		jfrogArtifactoryUrlEnv:  "http://127.0.0.1:8081/artifactory",
		jfrogXrayUrlEnv:         "http://127.0.0.1:8081/xray",
		JFrogTokenEnv:           "token",
		GitProvider:             string(BitbucketServer),
		GitRepoOwnerEnv:         "jfrog",
		GitRepoEnv:              "frogbot",
		GitTokenEnv:             "123456789",
		GitBaseBranchEnv:        "dev",
		GitBitBucketUsernameEnv: "bbuser",
	})
	extractAndAssertParamsFromEnv(t, false, ScanRepository)
}

func TestExtractParamsFromEnvToken(t *testing.T) {
	SetEnvAndAssert(t, map[string]string{
		JFrogUrlEnv:             "http://127.0.0.1:8081",
		JFrogTokenEnv:           "token",
		GitProvider:             string(BitbucketServer),
		GitRepoOwnerEnv:         "jfrog",
		GitRepoEnv:              "frogbot",
		GitTokenEnv:             "123456789",
		GitBaseBranchEnv:        "dev",
		GitBitBucketUsernameEnv: "bbuser",
	})
	extractAndAssertParamsFromEnv(t, true, ScanRepository)
}

func TestExtractParamsFromEnvBasicAuth(t *testing.T) {
	defer func() {
		assert.NoError(t, SanitizeEnv())
	}()
	SetEnvAndAssert(t, map[string]string{
		JFrogUrlEnv:             "http://127.0.0.1:8081",
		JFrogUserEnv:            "admin",
		JFrogPasswordEnv:        "password",
		GitProvider:             string(BitbucketServer),
		GitRepoOwnerEnv:         "jfrog",
		GitRepoEnv:              "frogbot",
		GitTokenEnv:             "123456789",
		GitBaseBranchEnv:        "dev",
		GitBitBucketUsernameEnv: "bbuser",
	})

	server, err := extractJFrogCredentialsFromEnvs()
	assert.NoError(t, err)
	gitParams, err := extractGitParamsFromEnvs()
	assert.NoError(t, err)
	_, err = BuildRepositoryFromEnv("xrayVersion", "xscVersion", nil, gitParams, server, ScanRepository)
	assert.NoError(t, err)

	assert.Equal(t, "admin", server.User)
	assert.Equal(t, "password", server.Password)
	assert.Empty(t, server.AccessToken)
}

func TestExtractVcsProviderFromEnv(t *testing.T) {
	_, err := extractVcsProviderFromEnv()
	assert.Error(t, err)
	defer func() {
		assert.NoError(t, SanitizeEnv())
	}()

	SetEnvAndAssert(t, map[string]string{GitProvider: string(GitHub)})
	vcsProvider, err := extractVcsProviderFromEnv()
	assert.NoError(t, err)
	assert.Equal(t, vcsutils.GitHub, vcsProvider)

	SetEnvAndAssert(t, map[string]string{GitProvider: string(GitLab)})
	vcsProvider, err = extractVcsProviderFromEnv()
	assert.NoError(t, err)
	assert.Equal(t, vcsutils.GitLab, vcsProvider)

	SetEnvAndAssert(t, map[string]string{GitProvider: string(BitbucketServer)})
	vcsProvider, err = extractVcsProviderFromEnv()
	assert.NoError(t, err)
	assert.Equal(t, vcsutils.BitbucketServer, vcsProvider)

	SetEnvAndAssert(t, map[string]string{GitProvider: string(BitbucketCloud)})
	vcsProvider, err = extractVcsProviderFromEnv()
	assert.NoError(t, err)
	assert.Equal(t, vcsutils.BitbucketCloud, vcsProvider)

	SetEnvAndAssert(t, map[string]string{GitProvider: string(AzureRepos)})
	vcsProvider, err = extractVcsProviderFromEnv()
	assert.NoError(t, err)
	assert.Equal(t, vcsutils.AzureRepos, vcsProvider)
}

func TestExtractGitParamsFromEnvs_BitbucketCloudNoUsernameRequired(t *testing.T) {
	defer func() {
		assert.NoError(t, SanitizeEnv())
	}()
	SetEnvAndAssert(t, map[string]string{
		GitRepoEnv:      "frogbot",
		GitProvider:     string(BitbucketCloud),
		GitRepoOwnerEnv: "jfrog",
		GitTokenEnv:     "token123",
	})
	// Bitbucket Cloud supports Bearer token auth (Repository/Workspace Access Tokens) without a username.
	params, err := extractGitParamsFromEnvs()
	assert.NoError(t, err)
	assert.Empty(t, params.Username)
}

func TestExtractGitParamsFromEnvs(t *testing.T) {
	defer func() {
		assert.NoError(t, SanitizeEnv())
	}()

	_, err := extractGitParamsFromEnvs()
	assert.EqualError(t, err, "'JF_GIT_REPO' environment variable is missing")

	SetEnvAndAssert(t, map[string]string{GitRepoEnv: "frogbot"})
	_, err = extractGitParamsFromEnvs()
	assert.EqualError(t, err, "JF_GIT_PROVIDER should be one of: 'github', 'gitlab', 'bitbucketServer', 'bitbucketCloud' or 'azureRepos'")

	SetEnvAndAssert(t, map[string]string{GitProvider: "github"})
	_, err = extractGitParamsFromEnvs()
	assert.EqualError(t, err, "'JF_GIT_OWNER' environment variable is missing")

	SetEnvAndAssert(t, map[string]string{GitRepoOwnerEnv: "jfrog"})
	_, err = extractGitParamsFromEnvs()
	assert.EqualError(t, err, "'JF_GIT_TOKEN' environment variable is missing")

	SetEnvAndAssert(t, map[string]string{GitTokenEnv: "token123"})
	gitParams, err := extractGitParamsFromEnvs()
	assert.NoError(t, err)

	assert.Equal(t, "frogbot", gitParams.RepoName)
	assert.Equal(t, vcsutils.GitHub, gitParams.GitProvider)
	assert.Equal(t, "jfrog", gitParams.RepoOwner)
	assert.Equal(t, "token123", gitParams.Token)
	assert.Empty(t, gitParams.Workspace)
	assert.Empty(t, gitParams.PullRequestHeadSha)

	SetEnvAndAssert(t, map[string]string{GitPullRequestHeadShaEnv: " 0123456789abcdef0123456789abcdef01234567 "})
	gitParams, err = extractGitParamsFromEnvs()
	assert.NoError(t, err)
	assert.Equal(t, "0123456789abcdef0123456789abcdef01234567", gitParams.PullRequestHeadSha)

	SetEnvAndAssert(t, map[string]string{GitWorkspaceEnv: "my-workspace"})
	gitParams, err = extractGitParamsFromEnvs()
	assert.NoError(t, err)
	assert.Equal(t, "my-workspace", gitParams.Workspace)
}

func extractAndAssertParamsFromEnv(t *testing.T, platformUrl bool, commandName string) {
	server, err := extractJFrogCredentialsFromEnvs()
	assert.NoError(t, err)
	gitParams, err := extractGitParamsFromEnvs()
	assert.NoError(t, err)
	configFile, err := BuildRepositoryFromEnv("xrayVersion", "xscVersion", nil, gitParams, server, commandName)
	assert.NoError(t, err)
	err = SanitizeEnv()
	assert.NoError(t, err)
	AssertSanitizedEnv(t)

	configServer := server
	if platformUrl {
		assert.Equal(t, "http://127.0.0.1:8081/", configServer.Url)
	}
	assert.Equal(t, "http://127.0.0.1:8081/artifactory/", configServer.ArtifactoryUrl)
	assert.Equal(t, "http://127.0.0.1:8081/xray/", configServer.XrayUrl)
	assert.Equal(t, "token", configServer.AccessToken)

	assert.Equal(t, vcsutils.BitbucketServer, configFile.GitProvider)
	assert.Equal(t, "jfrog", configFile.RepoOwner)
	assert.Equal(t, "frogbot", configFile.RepoName)
	assert.Equal(t, "123456789", configFile.Token)
	// ScanRepository / AutoPr command context
	if commandName == ScanRepository || commandName == AutoPr {
		assert.Equal(t, "dev", configFile.Branches[0])
		assert.Equal(t, int64(0), configFile.PullRequestDetails.ID)
	} else {
		// ScanPullRequest context
		assert.Equal(t, int64(1), configFile.PullRequestDetails.ID)
	}
}

func TestBuildRepositoryFromEnv(t *testing.T) {
	SetEnvAndAssert(t, map[string]string{
		JFrogUrlEnv:            "",
		jfrogArtifactoryUrlEnv: "http://127.0.0.1:8081/artifactory",
		jfrogXrayUrlEnv:        "http://127.0.0.1:8081/xray",
		JFrogUserEnv:           "admin",
		JFrogPasswordEnv:       "password",
		jfrogProjectEnv:        "projectKey",
	})
	defer func() {
		assert.NoError(t, SanitizeEnv())
	}()

	gitParams := Git{
		GitProvider: vcsutils.GitHub,
		VcsInfo: vcsclient.VcsInfo{
			APIEndpoint: "https://github.com",
			Token:       "123456789",
		},
		RepoName:           "repoName",
		Branches:           []string{"master"},
		RepoOwner:          "jfrog",
		PullRequestDetails: vcsclient.PullRequestInfo{ID: 17},
	}
	server := config.ServerDetails{
		ArtifactoryUrl: "http://127.0.0.1:8081/artifactory",
		XrayUrl:        "http://127.0.0.1:8081/xray",
		User:           "admin",
		Password:       "password",
	}
	repo, err := BuildRepositoryFromEnv("xrayVersion", "xscVersion", nil, &gitParams, &server, ScanRepository)
	assert.NoError(t, err)
	validateBuildRepo(t, &repo, &gitParams, &server, ScanRepository)

	repo, err = BuildRepositoryFromEnv("xrayVersion", "xscVersion", nil, &gitParams, &server, AutoPr)
	assert.NoError(t, err)
	validateBuildRepo(t, &repo, &gitParams, &server, AutoPr)

	repo, err = BuildRepositoryFromEnv("xrayVersion", "xscVersion", nil, &gitParams, &server, ScanPullRequest)
	assert.NoError(t, err)
	validateBuildRepo(t, &repo, &gitParams, &server, ScanPullRequest)
}

func validateBuildRepo(t *testing.T, repo *Repository, gitParams *Git, server *config.ServerDetails, commandName string) {
	assert.Equal(t, "repoName", repo.RepoName)
	assert.Equal(t, "xrayVersion", repo.XrayVersion)
	assert.Equal(t, "xscVersion", repo.XscVersion)

	assert.Equal(t, gitParams.RepoOwner, repo.RepoOwner)
	assert.Equal(t, gitParams.GitProvider, repo.GitProvider)
	assert.Equal(t, gitParams.Token, repo.VcsInfo.Token)
	assert.Equal(t, gitParams.APIEndpoint, repo.VcsInfo.APIEndpoint)

	assert.Equal(t, server.ArtifactoryUrl, repo.Server.ArtifactoryUrl)
	assert.Equal(t, server.XrayUrl, repo.Server.XrayUrl)
	assert.Equal(t, server.User, repo.Server.User)
	assert.Equal(t, server.Password, repo.Server.Password)

	if commandName == ScanRepository || commandName == AutoPr {
		assert.ElementsMatch(t, gitParams.Branches, repo.Branches)
	}

	if commandName == ScanPullRequest {
		assert.NotZero(t, repo.PullRequestDetails.ID)
	}

}

func TestVerifyValidApiEndpoint(t *testing.T) {
	testsCases := []struct {
		endpointUrl   string
		expectedError bool
	}{
		{endpointUrl: "https://git.company.info"},
		{endpointUrl: "http://git.company.info"},
		{endpointUrl: "justAString", expectedError: true},
		{endpointUrl: ""},
		{endpointUrl: "git.company.info", expectedError: true},
	}
	for _, test := range testsCases {
		t.Run(test.endpointUrl, func(t *testing.T) {
			err := verifyValidApiEndpoint(test.endpointUrl)
			if test.expectedError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestGetConfigurationProfile(t *testing.T) {
	testcases := []struct {
		name              string
		xrayVersion       string
		failureExpected   bool
		profileWithRepo   bool
		mockRepoInfoErr   bool
		workspace         string
		expectedWorkspace string
	}{
		{
			name:            "Deprecated Server - Xray version is too low",
			xrayVersion:     "1.0.0",
			failureExpected: true,
		},
		{
			name:            "Profile by URL - Valid ConfigProfile",
			xrayVersion:     services.ConfigProfileNewSchemaMinXrayVersion,
			failureExpected: false,
			profileWithRepo: true,
		},
		{
			name:            "Profile by URL - Failed fetching repository info",
			xrayVersion:     services.ConfigProfileNewSchemaMinXrayVersion,
			failureExpected: true,
			profileWithRepo: true,
			mockRepoInfoErr: true,
		},
		{
			name:              "Profile by URL - Workspace forwarded to XSC",
			xrayVersion:       services.ConfigProfileNewSchemaMinXrayVersion,
			failureExpected:   false,
			profileWithRepo:   true,
			workspace:         "my-workspace",
			expectedWorkspace: "my-workspace",
		},
	}

	for _, testcase := range testcases {
		t.Run(testcase.name, func(t *testing.T) {
			mockServer, serverDetails, observedProfileByUrlReq := CreateXscMockServerForConfigProfile(t, testcase.xrayVersion)
			defer mockServer.Close()

			var mockVcsClient *testdata.MockVcsClient
			var mockGitParams *Git
			if testcase.profileWithRepo {
				mockVcsClient = createMockVcsClient(t, "myUser", "my-repo", testcase.mockRepoInfoErr)
				mockGitParams = &Git{
					RepoOwner: "myUser",
					RepoName:  "my-repo",
					Workspace: testcase.workspace,
				}
			}

			configProfile, repoCloneUrl, err := getConfigurationProfile(testcase.xrayVersion, serverDetails, mockVcsClient, mockGitParams, "")

			if testcase.failureExpected {
				assert.Error(t, err)
				return
			}

			require.NotNil(t, configProfile)
			assert.NoError(t, err)
			assert.Equal(t, testcase.expectedWorkspace, observedProfileByUrlReq.WorkspaceName)
			if testcase.profileWithRepo {
				assert.NotEmpty(t, repoCloneUrl)
			}
			configProfileContentForComparison, err := os.ReadFile(configProfileFile)
			assert.NoError(t, err)
			assert.NotEmpty(t, configProfileContentForComparison)
			var configProfileFromFile services.ConfigProfile
			err = json.Unmarshal(configProfileContentForComparison, &configProfileFromFile)
			assert.NoError(t, err)
			assert.Equal(t, configProfileFromFile, *configProfile)
		})
	}
}

func TestValidateConfigProfile(t *testing.T) {
	testCases := []struct {
		name          string
		configProfile *services.ConfigProfile
		expectedError string
	}{
		{
			name:          "Nil config profile",
			configProfile: nil,
			expectedError: "received a nil config profile",
		},
		{
			name: "No modules",
			configProfile: &services.ConfigProfile{
				ProfileName: "my-profile",
				Modules:     []services.Module{},
			},
			expectedError: "expected exactly 1 module in 'my-profile' profile, found 0. Frogbot currently supports only one module per config profile",
		},
		{
			name: "Multiple modules",
			configProfile: &services.ConfigProfile{
				ProfileName: "my-profile",
				Modules: []services.Module{
					{ModuleName: "module-1", PathFromRoot: "."},
					{ModuleName: "module-2", PathFromRoot: "subdir"},
				},
			},
			expectedError: "expected exactly 1 module in 'my-profile' profile, found 2. Frogbot currently supports only one module per config profile",
		},
		{
			name: "Module path not at root",
			configProfile: &services.ConfigProfile{
				ProfileName: "my-profile",
				Modules:     []services.Module{{ModuleName: "module-1", PathFromRoot: "subdir"}},
			},
			expectedError: "the module in the config profile should be associated with the root of the repository. Expected pathFromRoot to be '.' but received 'subdir'",
		},
		{
			name: "Valid config profile",
			configProfile: &services.ConfigProfile{
				ProfileName: "my-profile",
				Modules:     []services.Module{{ModuleName: "module-1", PathFromRoot: "."}},
			},
			expectedError: "",
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			err := validateConfigProfile(testCase.configProfile)
			if testCase.expectedError != "" {
				assert.EqualError(t, err, testCase.expectedError)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func createMockVcsClient(t *testing.T, repoOwner, repoName string, withError bool) *testdata.MockVcsClient {
	mockVcsClient := testdata.NewMockVcsClient(gomock.NewController(t))
	if withError {
		mockVcsClient.EXPECT().GetRepositoryInfo(context.Background(), repoOwner, repoName).Return(vcsclient.RepositoryInfo{}, fmt.Errorf("failed to fetch repository info"))
	} else {
		mockVcsClient.EXPECT().GetRepositoryInfo(context.Background(), repoOwner, repoName).Return(
			vcsclient.RepositoryInfo{
				CloneInfo: vcsclient.CloneInfo{
					HTTP: "https://github.com/myUser/my-repo.git",
					SSH:  "git@github.com:myUser/my-repo.git",
				},
				RepositoryVisibility: 0,
			}, nil,
		)
	}
	return mockVcsClient
}

func TestCreateFrogbotDetailsReleasesRepo(t *testing.T) {
	defer func() {
		assert.NoError(t, SanitizeEnv())
	}()
	testCases := []struct {
		name         string
		profile      *services.ConfigProfile
		envValue     string
		expectedRepo string
	}{
		{
			name:         "Profile only",
			profile:      &services.ConfigProfile{GeneralConfig: services.GeneralConfig{ScannersDownloadPath: "profile-repo"}},
			expectedRepo: "profile-repo",
		},
		{
			name:         "Env var only",
			profile:      &services.ConfigProfile{},
			envValue:     "env-repo",
			expectedRepo: "env-repo",
		},
		{
			name:         "Both, profile takes priority",
			profile:      &services.ConfigProfile{GeneralConfig: services.GeneralConfig{ScannersDownloadPath: "profile-repo"}},
			envValue:     "env-repo",
			expectedRepo: "profile-repo",
		},
		{
			name:         "Neither",
			profile:      &services.ConfigProfile{},
			expectedRepo: "",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			SetEnvAndAssert(t, map[string]string{jfrogReleasesRepoEnv: testCase.envValue})
			repository := Repository{Params: Params{ConfigProfile: testCase.profile}}
			frogbotDetails := createFrogbotDetails("", "", repository, nil, nil)
			assert.Equal(t, testCase.expectedRepo, frogbotDetails.ReleasesRepo)
		})
	}
}

func TestAutoPrDetailsSurviveSanitizeEnv(t *testing.T) {
	SetEnvAndAssert(t, map[string]string{
		AutoPrComponentNameEnv:   " axios ",
		AutoPrAffectedVersionEnv: "1.14.0",
		AutoPrFixVersionEnv:      "1.22.0",
		AutoPrCommitHashEnv:      "abc123",
	})
	defer func() {
		assert.NoError(t, SanitizeEnv())
	}()
	details := extractAutoPrDetailsFromEnvs()
	assert.NoError(t, SanitizeEnv())
	AssertSanitizedEnv(t)
	assert.Equal(t, AutoPrDetails{ComponentName: "axios", AffectedVersion: "1.14.0", FixVersion: "1.22.0", CommitHash: "abc123"}, details)
}

func TestBuildRepositoryFromEnvAutoPrDetails(t *testing.T) {
	SetEnvAndAssert(t, map[string]string{
		AutoPrComponentNameEnv:   "axios",
		AutoPrAffectedVersionEnv: "1.14.0",
		AutoPrFixVersionEnv:      "1.22.0",
	})
	defer func() {
		assert.NoError(t, SanitizeEnv())
	}()
	gitParams := Git{
		GitProvider: vcsutils.GitHub,
		RepoName:    "repoName",
		RepoOwner:   "jfrog",
		Branches:    []string{"master"},
	}
	server := &config.ServerDetails{}
	expected := AutoPrDetails{ComponentName: "axios", AffectedVersion: "1.14.0", FixVersion: "1.22.0"}

	repository, err := BuildRepositoryFromEnv("xrayVersion", "xscVersion", nil, &gitParams, server, AutoPr)
	assert.NoError(t, err)
	assert.Equal(t, expected, repository.AutoPr)

	repository, err = BuildRepositoryFromEnv("xrayVersion", "xscVersion", nil, &gitParams, server, ScanRepository)
	assert.NoError(t, err)
	assert.Equal(t, AutoPrDetails{}, repository.AutoPr)
}
