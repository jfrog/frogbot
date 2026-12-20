package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/jfrog/froggit-go/vcsclient"
	"github.com/jfrog/jfrog-cli-core/v2/utils/coreutils"
	"github.com/jfrog/jfrog-client-go/utils/io/fileutils"
	"github.com/jfrog/jfrog-client-go/utils/log"

	"github.com/jfrog/frogbot/v3/autopr"
	"github.com/jfrog/frogbot/v3/scanpullrequest"
	"github.com/jfrog/frogbot/v3/scanrepository"
	"github.com/jfrog/frogbot/v3/utils"
	"github.com/jfrog/jfrog-cli-security/utils/xsc"
	clitool "github.com/urfave/cli/v2"
)

type FrogbotCommand interface {
	// Run the command
	Run(config utils.Repository, client vcsclient.VcsClient) error
}

func GetCommands() []*clitool.Command {
	return []*clitool.Command{
		{
			Name:    utils.ScanPullRequest,
			Aliases: []string{"spr"},
			Usage:   "Scans a pull request with JFrog Xray for security vulnerabilities.",
			Action: func(ctx *clitool.Context) error {
				return Exec(&scanpullrequest.ScanPullRequestCmd{}, ctx.Command.Name)
			},
			Flags: []clitool.Flag{},
		},
		{
			Name:    utils.ScanRepository,
			Aliases: []string{"cfpr", "create-fix-pull-requests"},
			Usage:   "Scan the current branch and create pull requests with fixes if needed",
			Action: func(ctx *clitool.Context) error {
				return Exec(&scanrepository.ScanRepositoryCmd{}, ctx.Command.Name)
			},
			Flags: []clitool.Flag{},
		},
		{
			Name:    utils.AutoPr,
			Aliases: []string{"apr"},
			Usage:   "Fix a known vulnerable dependency and open a pull request with the fix",
			Action: func(ctx *clitool.Context) error {
				return Exec(&autopr.AutoPrCmd{}, ctx.Command.Name)
			},
			Flags: []clitool.Flag{},
		},
	}
}

func Exec(command FrogbotCommand, commandName string) (err error) {
	// Get frogbotDetails that contains the config, server, and VCS client
	log.Info("Frogbot version:", utils.FrogbotVersion)
	log.Debug("Executing Frogbot V3")
	frogbotDetails, err := utils.GetFrogbotDetails(commandName)
	if err != nil {
		return err
	}

	// Build the server configuration file
	originalJfrogHomeDir, tempJFrogHomeDir, err := utils.BuildServerConfigFile(frogbotDetails.ServerDetails)
	if err != nil {
		return err
	}
	defer func() {
		err = errors.Join(err, os.Setenv(utils.JfrogHomeDirEnv, originalJfrogHomeDir), fileutils.RemoveTempDir(tempJFrogHomeDir))
	}()

	// Set releases remote repository env if needed
	previousReleasesRepoEnv := os.Getenv(coreutils.ReleasesRemoteEnv)
	if frogbotDetails.ReleasesRepo != "" {
		if err = os.Setenv(coreutils.ReleasesRemoteEnv, fmt.Sprintf("frogbot/%s", frogbotDetails.ReleasesRepo)); err != nil {
			return
		}
		defer func() {
			err = errors.Join(err, os.Setenv(coreutils.ReleasesRemoteEnv, previousReleasesRepoEnv))
		}()
	}

	mapSkipChecksumVerificationEnv()

	// Invoke the command interface
	log.Info(fmt.Sprintf("Running Frogbot %q command", commandName))
	err = command.Run(frogbotDetails.Repository, frogbotDetails.GitClient)

	switch {
	case shouldReportError(err):
		if reportError := xsc.ReportError(frogbotDetails.XrayVersion, frogbotDetails.XscVersion, frogbotDetails.ServerDetails, err, "frogbot", frogbotDetails.Repository.JFrogProjectKey); reportError != nil {
			log.Debug(reportError)
		}
	case err != nil:
		log.Info(err.Error())
	default:
		log.Info(fmt.Sprintf("Frogbot %q command finished successfully", commandName))
	}
	return err
}

func mapSkipChecksumVerificationEnv() {
	skip, parseErr := strconv.ParseBool(os.Getenv(utils.FrogbotInsecureSkipChecksumVerificationEnv))
	if parseErr != nil || !skip {
		return
	}
	if _, exists := os.LookupEnv(utils.JfrogCliSkipDependenciesChecksumVerificationEnv); exists {
		log.Warn(fmt.Sprintf("%s is set, ignoring %s", utils.JfrogCliSkipDependenciesChecksumVerificationEnv, utils.FrogbotInsecureSkipChecksumVerificationEnv))
		return
	}
	if err := os.Setenv(utils.JfrogCliSkipDependenciesChecksumVerificationEnv, "true"); err != nil {
		log.Warn(fmt.Sprintf("Failed to set %s from %s: %s", utils.JfrogCliSkipDependenciesChecksumVerificationEnv, utils.FrogbotInsecureSkipChecksumVerificationEnv, err.Error()))
		return
	}
	log.Warn(fmt.Sprintf("%s is enabled. Cached dependencies are used without remote checksum verification (%s=true)", utils.FrogbotInsecureSkipChecksumVerificationEnv, utils.JfrogCliSkipDependenciesChecksumVerificationEnv))
}

func shouldReportError(err error) bool {
	if err == nil {
		return false
	}
	var skipped *autopr.ErrAutoPrSkipped
	return !errors.As(err, &skipped)
}
