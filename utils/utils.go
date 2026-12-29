package utils

import (
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jfrog/froggit-go/vcsclient"
	"github.com/jfrog/gofrog/version"
	"github.com/jfrog/jfrog-cli-core/v2/common/commands"
	"github.com/jfrog/jfrog-cli-core/v2/common/format"
	"github.com/jfrog/jfrog-cli-core/v2/utils/config"
	"github.com/jfrog/jfrog-cli-security/utils"
	"github.com/jfrog/jfrog-cli-security/utils/formats"
	"github.com/jfrog/jfrog-cli-security/utils/formats/snapshotconvertor"
	"github.com/jfrog/jfrog-cli-security/utils/formats/violationutils"
	"github.com/jfrog/jfrog-cli-security/utils/results"
	"github.com/jfrog/jfrog-cli-security/utils/results/conversion"
	"github.com/jfrog/jfrog-cli-security/utils/results/output"
	"github.com/jfrog/jfrog-cli-security/utils/techutils"
	"github.com/jfrog/jfrog-client-go/http/httpclient"
	"github.com/jfrog/jfrog-client-go/utils/errorutils"
	"github.com/jfrog/jfrog-client-go/utils/io/fileutils"
	"github.com/jfrog/jfrog-client-go/utils/log"
	"github.com/owenrumney/go-sarif/v3/pkg/report/v210/sarif"
	"golang.org/x/mod/semver"

	"github.com/jfrog/frogbot/v3/utils/gitlabreport"
	"github.com/jfrog/frogbot/v3/utils/issues"
)

const (
	ScanPullRequest                     = "scan-pull-request"
	ScanRepository                      = "scan-repository"
	AutoPr                              = "auto-pr"
	RootDir                             = "."
	branchNameRegex                     = `[~^:?\\\[\]@{}*]`
	dependencySubmissionFrogbotDetector = "JFrog Frogbot"
	frogbotUrl                          = "https://github.com/jfrog/frogbot"
	frogbotUploadRtRepoPath             = "frogbot"

	// Branch validation error messages
	branchInvalidChars             = "branch name cannot contain the following chars  ~, ^, :, ?, *, [, ], @, {, }"
	branchInvalidPrefix            = "branch name cannot start with '-' "
	branchCharsMaxLength           = 255
	branchInvalidLength            = "branch name length exceeded " + string(rune(branchCharsMaxLength)) + " chars"
	skipIndirectVulnerabilitiesMsg = "\n%s is an indirect dependency that will not be updated to version %s.\nFixing indirect dependencies can potentially cause conflicts with other dependencies that depend on the previous version.\nFrogbot skips this to avoid potential incompatibilities and breaking changes."
	skipBuildToolDependencyMsg     = "Skipping vulnerable package %s since it is not defined in your package descriptor file. " +
		"Update %s version to %s to fix this vulnerability."
	JfrogHomeDirEnv         = "JFROG_CLI_HOME_DIR"
	cyclonedxOutputFilename = "cyclonedx.json"
)

var (
	FrogbotVersion          = "0.0.0"
	branchInvalidCharsRegex = regexp.MustCompile(branchNameRegex)
)

var BuildToolsDependenciesMap = map[techutils.Technology][]string{
	techutils.Go:  {"github.com/golang/go"},
	techutils.Pip: {"pip", "setuptools", "wheel"},
}

type savedTargetSecrets struct {
	target  *results.TargetResults
	secrets []*sarif.Run
}

type ErrUnsupportedFix struct {
	PackageName  string
	FixedVersion string
	ErrorType    UnsupportedErrorType
}

type ErrNothingToCommit struct {
	PackageName string
}

// Custom error for unsupported fixes
// Currently we hold two unsupported reasons, indirect and build tools dependencies.
func (err *ErrUnsupportedFix) Error() string {
	if err.ErrorType == IndirectDependencyFixNotSupported {
		return fmt.Sprintf(skipIndirectVulnerabilitiesMsg, err.PackageName, err.FixedVersion)
	}
	return fmt.Sprintf(skipBuildToolDependencyMsg, err.PackageName, err.PackageName, err.FixedVersion)
}

func (err *ErrNothingToCommit) Error() string {
	if err.PackageName == "" {
		return "there were no changes to commit after attempting to fix vulnerable packages.\n" +
			"Note: Frogbot currently cannot address certain vulnerabilities in some package managers, which may result in the absence of changes"
	}
	return fmt.Sprintf("there were no changes to commit after fixing the package '%s'.\n"+
		"Note: Frogbot currently cannot address certain vulnerabilities in some package managers, which may result in the absence of changes", err.PackageName)
}

type VulnerabilityDetails struct {
	formats.VulnerabilityOrViolationRow
	SuggestedFixedVersion string
	IsDirectDependency    bool
	Cves                  []string
}

func NewVulnerabilityDetails(vulnerability formats.VulnerabilityOrViolationRow, fixVersion string) *VulnerabilityDetails {
	vulnDetails := &VulnerabilityDetails{
		VulnerabilityOrViolationRow: vulnerability,
		SuggestedFixedVersion:       fixVersion,
	}
	vulnDetails.SetCves(vulnerability.Cves)
	return vulnDetails
}

func (vd *VulnerabilityDetails) SetIsDirectDependency(isDirectDependency bool) {
	vd.IsDirectDependency = isDirectDependency
}

func (vd *VulnerabilityDetails) SetCves(cves []formats.CveRow) {
	for _, cve := range cves {
		vd.Cves = append(vd.Cves, cve.Id)
	}
}

// IsVersionGreater reports whether candidate is a later version than current.
// Go versions are ordered as semver, where a pre-release is older than its release and the 'v' prefix is optional.
func IsVersionGreater(candidate, current string, technology techutils.Technology) bool {
	if technology == techutils.Go {
		return semver.Compare("v"+strings.TrimPrefix(candidate, "v"), "v"+strings.TrimPrefix(current, "v")) > 0
	}
	return version.NewVersion(current).Compare(candidate) > 0
}

func (vd *VulnerabilityDetails) UpdateFixVersionIfMax(fixVersion string) {
	// Update vd.FixVersion as the maximum version if found a new version that is greater than the previous maximum version.
	if vd.SuggestedFixedVersion == "" || IsVersionGreater(fixVersion, vd.SuggestedFixedVersion, vd.Technology) {
		vd.SuggestedFixedVersion = fixVersion
	}
}

func ExtractVulnerabilitiesDetailsToRows(vulnDetails []*VulnerabilityDetails) []formats.VulnerabilityOrViolationRow {
	var rows []formats.VulnerabilityOrViolationRow
	for _, vuln := range vulnDetails {
		rows = append(rows, vuln.VulnerabilityOrViolationRow)
	}
	return rows
}

type ErrMissingEnv struct {
	VariableName string
}

func (e *ErrMissingEnv) Error() string {
	return fmt.Sprintf("'%s' environment variable is missing", e.VariableName)
}

// IsMissingEnvErr returns true if err is a type of ErrMissingEnv, otherwise false
func (e *ErrMissingEnv) IsMissingEnvErr(err error) bool {
	return errors.As(err, &e)
}

func Chdir(dir string) (cbk func() error, err error) {
	wd, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	if err = os.Chdir(dir); err != nil {
		return nil, fmt.Errorf("could not change dir to: %s\n%s", dir, err.Error())
	}
	return func() error { return os.Chdir(wd) }, err
}

func Md5Hash(values ...string) (string, error) {
	hash := crypto.MD5.New()
	for _, ob := range values {
		_, err := fmt.Fprint(hash, ob)
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

// Generates MD5Hash from a VulnerabilityOrViolationRow
// The map can be returned in different order from Xray, so we need to sort the strings before hashing.
func VulnerabilityDetailsToMD5Hash(vulnerabilities ...formats.VulnerabilityOrViolationRow) (string, error) {
	hash := crypto.MD5.New()
	var keys []string
	for _, vuln := range vulnerabilities {
		keys = append(keys, GetVulnerabiltiesUniqueID(vuln))
	}
	sort.Strings(keys)
	for key, value := range keys {
		if _, err := fmt.Fprint(hash, key, value); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func UploadRepoSarifResultsToGithubSecurityTab(scanResults *results.SecurityCommandResults, repo *Repository, branch string, client vcsclient.VcsClient) error {
	report, hasRuns, err := generateFrogbotSarifReport(scanResults)
	if err != nil {
		return err
	}
	if !hasRuns {
		log.Info("No runs found in the SARIF report, skipping upload to GitHub Security Tab")
		return nil
	}
	_, err = client.UploadCodeScanning(context.Background(), repo.RepoOwner, repo.RepoName, branch, report)
	if err != nil {
		return fmt.Errorf("upload code scanning for %s branch failed with: %s", branch, err.Error())
	}
	log.Info("The complete scanning results have been uploaded to your Code Scanning alerts view")
	return nil
}

func UploadPrSarifToGithubSecurityTab(scanResults *results.SecurityCommandResults, repo *Repository, prId int64, client vcsclient.VcsClient) error {
	report, hasRuns, err := generateFrogbotSarifReport(scanResults)
	if err != nil {
		return err
	}
	if !hasRuns {
		log.Info("No runs found in the SARIF report, skipping upload to GitHub Security Tab")
		return nil
	}

	ctx := context.Background()
	commitHash := repo.Params.Git.PullRequestHeadSha
	if commitHash == "" {
		commit, err := client.GetLatestCommit(ctx, repo.Params.Git.RepoOwner, repo.Params.Git.RepoName, repo.Params.Git.PullRequestDetails.Source.Name)
		if err != nil {
			return fmt.Errorf("failed to get latest commit for PR #%d source branch: %s", prId, err.Error())
		}
		commitHash = commit.Hash
	}

	prRef := fmt.Sprintf("refs/pull/%d/head", prId)
	if _, err = client.UploadCodeScanningWithRef(ctx, repo.Params.Git.RepoOwner, repo.Params.Git.RepoName, prRef, commitHash, report); err != nil {
		return fmt.Errorf("failed to upload PR security results to GitHub Code Scanning: %s", err.Error())
	}

	log.Info(fmt.Sprintf("Successfully uploaded security scan results to GitHub Code Scanning for PR #%d", prId))
	return nil
}

func UploadSbomSnapshotToGithubDependencyGraph(owner, repo string, scanResults *results.SecurityCommandResults, client vcsclient.VcsClient, branch string) error {
	if scanResults == nil {
		return fmt.Errorf("got an empty scan results")
	}
	cyclonedxWithSbom, err := conversion.NewCommandResultsConvertor(conversion.ResultConvertParams{HasViolationContext: scanResults.HasViolationContext(), IncludeVulnerabilities: scanResults.IncludesVulnerabilities(), IncludeSbom: true}).ConvertToCycloneDx(scanResults)
	if err != nil {
		return fmt.Errorf("failed to convert results to CycloneDX format: %w", err)
	}
	var jobId, jobCorrelator, commitSha string
	if jobId = getTrimmedEnv(utils.CurrentGithubWorkflowJobEnvVar); jobId == "" {
		return fmt.Errorf("%s env var is empty and required for Github Dependency submission", utils.CurrentGithubWorkflowJobEnvVar)
	}
	workflowName := getTrimmedEnv(utils.CurrentGithubWorkflowNameEnvVar)
	if workflowName == "" {
		return fmt.Errorf("%s env var is empty and required for Github Dependency submission", utils.CurrentGithubWorkflowNameEnvVar)
	}
	jobCorrelator = fmt.Sprintf("%s_%s", workflowName, jobId)
	if commitSha = getTrimmedEnv(utils.CurrentGithubShaEnvVar); commitSha == "" {
		return fmt.Errorf("%s env var is empty and required for Github Dependency submission", utils.CurrentGithubShaEnvVar)
	}

	snapshot, err := snapshotconvertor.CreateGithubSnapshotFromSbom(cyclonedxWithSbom, 0, scanResults.StartTime, jobId, jobCorrelator, commitSha, branch, dependencySubmissionFrogbotDetector, FrogbotVersion, frogbotUrl)
	if err != nil {
		return fmt.Errorf("failed to convert CycloneDX to SBOM snapshot: %w", err)
	}

	if err = client.UploadSnapshotToDependencyGraph(context.Background(), owner, repo, snapshot); err != nil {
		snapshotJson, e := utils.GetAsJsonString(snapshot, false, true)
		if e != nil {
			return fmt.Errorf("failed to upload SBOM snapshot to GitHub: %w", err)
		}
		return fmt.Errorf("failed to upload SBOM snapshot to GitHub: %w\nSent Snapshot:\n%s", err, snapshotJson)
	}
	return nil
}

func generateFrogbotSarifReport(extendedResults *results.SecurityCommandResults) (string, bool, error) {
	if extendedResults == nil {
		return "", false, fmt.Errorf("got an empty scan results")
	}
	convertor := conversion.NewCommandResultsConvertor(conversion.ResultConvertParams{
		IncludeVulnerabilities: extendedResults.IncludesVulnerabilities(),
		HasViolationContext:    extendedResults.HasViolationContext(),
	})
	sarifReport, err := convertor.ConvertToSarif(extendedResults)
	if err != nil {
		return "", false, err
	}
	hasRuns := sarifReport != nil && len(sarifReport.Runs) > 0
	stringReport, err := output.WriteSarifResultsAsString(sarifReport, false)
	return stringReport, hasRuns, err
}

func DownloadRepoToTempDir(client vcsclient.VcsClient, repoOwner, repoName, branch string) (wd string, cleanup func() error, err error) {
	wd, err = fileutils.CreateTempDir()
	if err != nil {
		return
	}
	cleanup = func() error {
		return fileutils.RemoveTempDir(wd)
	}
	log.Debug(fmt.Sprintf("Downloading <%s/%s/%s> to: '%s'", repoOwner, repoName, branch, wd))
	if err = client.DownloadRepository(context.Background(), repoOwner, repoName, branch, wd); err != nil {
		err = fmt.Errorf("failed to download branch: <%s/%s/%s> with error: %s", repoOwner, repoName, branch, err.Error())
		return
	}
	log.Debug("Repository download completed")
	return
}

// GetRelativeWd receive a base working directory along with a full path containing the base working directory, and the relative part is returned without the base prefix.
func GetRelativeWd(fullPathWd, baseWd string) string {
	fullPathWd = strings.TrimSuffix(fullPathWd, string(os.PathSeparator))
	if fullPathWd == baseWd {
		return ""
	}

	return strings.TrimPrefix(fullPathWd, baseWd+string(os.PathSeparator))
}

// The impact graph of direct dependencies consists of only two elements.
func IsDirectDependency(impactPath [][]formats.ComponentRow) (bool, error) {
	if len(impactPath) == 0 {
		return false, fmt.Errorf("empty impact path was provided")
	}
	return len(impactPath[0]) < 3, nil
}

func validateBranchName(branchName string) error {
	// Default is "" which will be replaced with default template
	if len(branchName) == 0 {
		return nil
	}
	branchNameWithoutPlaceHolders := formatStringWithPlaceHolders(branchName, "", "", "", "", true)
	if branchInvalidCharsRegex.MatchString(branchNameWithoutPlaceHolders) {
		return errors.New(branchInvalidChars)
	}
	// Prefix cannot be '-'
	if branchName[0] == '-' {
		return errors.New(branchInvalidPrefix)
	}
	if len(branchName) > branchCharsMaxLength {
		return errors.New(branchInvalidLength)
	}
	return nil
}

func BuildServerConfigFile(server *config.ServerDetails) (previousJFrogHomeDir, currentJFrogHomeDir string, err error) {
	// Create temp dir to store server config inside
	currentJFrogHomeDir, err = fileutils.CreateTempDir()
	if err != nil {
		return
	}
	// Save current JFrog Home dir
	previousJFrogHomeDir = os.Getenv(JfrogHomeDirEnv)
	// Set the temp dir as the JFrog Home dir
	if err = os.Setenv(JfrogHomeDirEnv, currentJFrogHomeDir); err != nil {
		return
	}
	cc := commands.NewConfigCommand(commands.AddOrEdit, "frogbot").SetDetails(server)
	err = cc.Run()
	return
}

func GetVulnerabiltiesUniqueID(vulnerability formats.VulnerabilityOrViolationRow) string {
	return results.GetUniqueKey(
		vulnerability.ImpactedDependencyName,
		vulnerability.ImpactedDependencyVersion,
		vulnerability.IssueId,
		len(vulnerability.FixedVersions) > 0)
}

func ConvertSarifPathsToRelative(issues *issues.ScansIssuesCollection, workingDirs ...string) {
	convertSarifPathsInCveApplicability(issues.ScaVulnerabilities, workingDirs...)
	convertSarifPathsInIacs(issues.IacVulnerabilities, workingDirs...)
	convertSarifPathsInServices(issues.ServicesVulnerabilities, workingDirs...)
	convertSarifPathsInSecrets(issues.SecretsVulnerabilities, workingDirs...)
	convertSarifPathsInSast(issues.SastVulnerabilities, workingDirs...)
	convertSarifPathsInCveApplicability(issues.ScaViolations, workingDirs...)
	convertSarifPathsInIacs(issues.IacViolations, workingDirs...)
	convertSarifPathsInServices(issues.ServicesViolations, workingDirs...)
	convertSarifPathsInSecrets(issues.SecretsViolations, workingDirs...)
	convertSarifPathsInSast(issues.SastViolations, workingDirs...)
}

func convertSarifPathsInCveApplicability(vulnerabilities []formats.VulnerabilityOrViolationRow, workingDirs ...string) {
	for _, row := range vulnerabilities {
		for _, cve := range row.Cves {
			if cve.Applicability != nil {
				for i := range cve.Applicability.Evidence {
					for _, wd := range workingDirs {
						cve.Applicability.Evidence[i].File = utils.GetRelativePath(cve.Applicability.Evidence[i].File, wd)
					}
				}
			}
		}
	}
}

func convertSarifPathsInIacs(iacs []formats.SourceCodeRow, workingDirs ...string) {
	for i := range iacs {
		iac := &iacs[i]
		for _, wd := range workingDirs {
			iac.Location.File = utils.GetRelativePath(iac.Location.File, wd)
		}
	}
}

func convertSarifPathsInServices(services []formats.SourceCodeRow, workingDirs ...string) {
	for i := range services {
		service := &services[i]
		for _, wd := range workingDirs {
			service.Location.File = utils.GetRelativePath(service.Location.File, wd)
		}
	}
}

func convertSarifPathsInSecrets(secrets []formats.SourceCodeRow, workingDirs ...string) {
	for i := range secrets {
		secret := &secrets[i]
		for _, wd := range workingDirs {
			secret.Location.File = utils.GetRelativePath(secret.Location.File, wd)
		}
	}
}

func convertSarifPathsInSast(sast []formats.SourceCodeRow, workingDirs ...string) {
	for i := range sast {
		sastIssue := &sast[i]
		for _, wd := range workingDirs {
			sastIssue.Location.File = utils.GetRelativePath(sastIssue.Location.File, wd)
			for f := range sastIssue.CodeFlow {
				for l := range sastIssue.CodeFlow[f] {
					sastIssue.CodeFlow[f][l].File = utils.GetRelativePath(sastIssue.CodeFlow[f][l].File, wd)
				}
			}
		}
	}
}

// Normalizes whitespace in text, ensuring that words are separated by a single space, and any extra whitespace is removed.
func normalizeWhitespaces(text string) string {
	return strings.Join(strings.Fields(text), " ")
}

// Converts Technology array into a string with a separator.
func techArrayToString(techsArray []techutils.Technology, separator string) (result string) {
	if len(techsArray) == 0 {
		return ""
	}
	if len(techsArray) < 2 {
		return techsArray[0].ToFormal()
	}
	var techString []string
	for _, tech := range techsArray {
		techString = append(techString, tech.ToFormal())
	}
	return strings.Join(techString, separator)
}

type UrlAccessChecker struct {
	connected bool
	waitGroup sync.WaitGroup
	url       string
}

// CheckConnection checks if the url is accessible in a separate goroutine not to block the main thread
func CheckConnection(url string) *UrlAccessChecker {
	checker := &UrlAccessChecker{url: url}

	checker.waitGroup.Add(1)
	go func() {
		defer checker.waitGroup.Done()
		checker.connected = isUrlAccessible(url)
	}()

	return checker
}

// IsConnected checks if the URL is accessible, waits for the connection check goroutine to finish
func (ic *UrlAccessChecker) IsConnected() bool {
	ic.waitGroup.Wait()
	return ic.connected
}

// isUrlAccessible Checks if the url is accessible
func isUrlAccessible(url string) bool {
	// Build client
	client, err := httpclient.ClientBuilder().Build()
	if err != nil {
		log.Debug(fmt.Sprintf("Can't check access to '%s', build client:\n%s", url, err.Error()))
		return false
	}
	// Send HEAD request to check if the url is accessible
	req, err := http.NewRequest(http.MethodHead, url, nil)
	if errorutils.CheckError(err) != nil {
		log.Debug(fmt.Sprintf("Can't check access to '%s', error while building request:\n%s", url, err.Error()))
		return false
	}
	log.Debug(fmt.Sprintf("Sending HTTP %s request to: '%s'", req.Method, req.URL))
	//#nosec G704 -- The URL is intentionally provided by the caller to check connectivity.
	resp, err := client.GetClient().Do(req)
	if errorutils.CheckError(err) != nil {
		log.Debug(fmt.Sprintf("Can't check access to '%s', error while sending request:\n%s", url, err.Error()))
		return false
	}
	return resp != nil && resp.StatusCode == http.StatusOK
}

// CreateErrorIfFailUponScannerErrorEnabled This function checks if fail upn scanner error configuration is enabled by the user.
// If not - instead of returning an error we log the error and continue as if we didn't have an error
func CreateErrorIfFailUponScannerErrorEnabled(fail bool, messageForLog string, err error) error {
	if !fail {
		log.Warn(fmt.Sprintf("%s: %v", messageForLog, err))
		return nil
	}
	return err
}

func WriteScanResultsToGitlabDir(outputDir string, scanResults *results.SecurityCommandResults, startTime time.Time) error {
	if outputDir == "" {
		return fmt.Errorf("output directory is required")
	}
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	endTime := time.Now().UTC()

	if err := writeCycloneDxToDir(outputDir, scanResults); err != nil {
		return fmt.Errorf("write CycloneDX: %w", err)
	}
	report, err := gitlabreport.ConvertToGitLabDependencyScanningReport(scanResults, startTime, endTime, FrogbotVersion)
	if err != nil {
		return fmt.Errorf("convert to GitLab report: %w", err)
	}
	if err = gitlabreport.WriteDependencyScanningReport(outputDir, report); err != nil {
		return fmt.Errorf("write GitLab report: %w", err)
	}
	log.Info(fmt.Sprintf("Scan results written to %s (CycloneDX and GitLab dependency-scanning format)", outputDir))
	return nil
}

func writeCycloneDxToDir(outputDir string, scanResults *results.SecurityCommandResults) error {
	if scanResults == nil {
		return fmt.Errorf("scan results are required")
	}
	fullBom, err := conversion.NewCommandResultsConvertor(conversion.ResultConvertParams{
		HasViolationContext:    scanResults.HasViolationContext(),
		IncludeVulnerabilities: true,
		IncludeSbom:            true,
	}).ConvertToCycloneDx(scanResults)
	if err != nil {
		return fmt.Errorf("convert to CycloneDX: %w", err)
	}
	bom := fullBom.BOM
	gitlabreport.EnrichCycloneDXBOMForGitLabReachability(&bom, scanResults)
	path := filepath.Join(outputDir, cyclonedxOutputFilename)
	if err = utils.SaveCdxContentToFile(path, &bom); err != nil {
		return fmt.Errorf("encode CycloneDX: %w", err)
	}
	log.Info(fmt.Sprintf("CycloneDX SBOM written to %s", path))
	return nil
}

func PrintScanResultsTable(scanResults *results.SecurityCommandResults, showSecrets bool) {
	if scanResults == nil {
		return
	}
	if !showSecrets {
		restore := hideSecretsForPrinting(scanResults)
		defer restore()
	}
	extraMessages := []string{}
	if scanResults.ResultsPlatformUrl != "" {
		extraMessages = append(extraMessages, output.GetCommandResultsPlatformUrlMessage(scanResults, true))
	}
	if err := output.NewResultsWriter(scanResults).
		SetExtraMessages(extraMessages).
		SetOutputFormat(format.Table).
		PrintScanResults(); err != nil {
		log.Warn(fmt.Sprintf("Failed to print scan results table: %s", err.Error()))
	}
}

func hideSecretsForPrinting(scanResults *results.SecurityCommandResults) (restore func()) {
	var savedTargets []savedTargetSecrets
	for _, target := range scanResults.Targets {
		if target == nil || target.JasResults == nil {
			continue
		}
		savedTargets = append(savedTargets, savedTargetSecrets{target: target, secrets: target.JasResults.JasVulnerabilities.SecretsScanResults})
		target.JasResults.JasVulnerabilities.SecretsScanResults = nil
	}
	var savedViolationsSecrets []violationutils.JasViolation
	if scanResults.Violations != nil {
		savedViolationsSecrets = scanResults.Violations.Secrets
		scanResults.Violations.Secrets = nil
	}
	return func() {
		for _, saved := range savedTargets {
			saved.target.JasResults.JasVulnerabilities.SecretsScanResults = saved.secrets
		}
		if scanResults.Violations != nil {
			scanResults.Violations.Secrets = savedViolationsSecrets
		}
	}
}
