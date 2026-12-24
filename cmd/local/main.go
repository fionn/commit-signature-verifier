// Package main runs a non-server process to fetch a commit and exercise part of
// the service logic.
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/google/go-github/v94/github"
	"github.com/jferrl/go-githubauth"

	"github.com/fionn/commit-signature-verifier/internal/configuration"
	"github.com/fionn/commit-signature-verifier/service"
)

func parseArgs() (repoFullName, branch, commit string, err error) {
	arguments := os.Args
	if len(arguments) != 4 {
		return "", "", "",
			fmt.Errorf("expected exactly three arguments, received %d", len(arguments)-1)
	}

	return arguments[1], arguments[2], arguments[3], nil
}

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr,
		&slog.HandlerOptions{Level: slog.LevelDebug})))

	repoFullName, branch, commit, err := parseArgs()
	if err != nil {
		panic(err)
	}

	owner, repo, ok := strings.Cut(repoFullName, "/")
	if !ok {
		panic("malformed repo owner/name")
	}

	event := github.PushEvent{
		After:   &commit,
		Ref:     &branch,
		Deleted: new(false),
		Repo: &github.PushEventRepository{
			FullName:      &repoFullName,
			Name:          &repo,
			DefaultBranch: new("master"),
			Owner: &github.User{
				Name: &owner,
			},
		},
	}

	config, err := configuration.FromEnv()
	if err != nil {
		panic(err)
	}

	installationIDStr, ok := os.LookupEnv("INSTALLATION_ID")
	if !ok {
		panic("missing INSTALLATION_ID")
	}
	installationID, err := strconv.ParseInt(installationIDStr, 10, 64)
	if err != nil {
		panic(err)
	}

	githubTokenSource, err := githubauth.NewApplicationTokenSource(config.ClientID, config.PrivateKey)
	if err != nil {
		panic(err)
	}

	g, err := service.NewGitHubClient(githubTokenSource, installationID, config.StatusCheckLabel)
	if err != nil {
		panic(err)
	}

	status := g.StatusFromEvent(context.Background(), &event)

	fmt.Println(*status.Description)

	if *status.State != "success" {
		os.Exit(1)
	}
}
