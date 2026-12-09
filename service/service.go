// Package service defines all the core logic for interacting with GitHub,
// i.e. listening for commits and responding to them, with a handler that
// verifies the commit signature, passing off cryptography-related functions to
// external packages.
package service

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/httplog/v3"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/google/go-github/v88/github"

	"github.com/fionn/commit-signature-verifier/internal/configuration"
	"github.com/fionn/commit-signature-verifier/internal/xssh"
)

// GitHub encapsulates GitHub-related functionality.
type GitHub struct {
	client *github.Client
}

// Service wraps the configuration and provides and methods to handle commit
// payloads.
type Service struct {
	config          configuration.Configuration
	whitelistRanges []net.IPNet
}

func getGitHubHookIPRanges(ctx context.Context) (hookRanges []net.IPNet, err error) {
	client, err := github.NewClient()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()

	meta, _, err := client.Meta.Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to reach GitHub metadata service: %w", err)
	}

	for _, s := range meta.Hooks {
		_, hookRange, err := net.ParseCIDR(s)
		if err != nil {
			return nil, err
		}
		hookRanges = append(hookRanges, *hookRange)
	}
	return hookRanges, nil
}

// allowedSource determines if the given request is from an allowed source,
// based on the IP address whitelist in the service and on the alleged source IP
// address. This is best effort and will fail open.
func (s Service) allowedSource(r *http.Request) bool {
	if len(s.whitelistRanges) == 0 {
		return true
	}

	sourceIPAddress := net.ParseIP(r.Header.Get("Fly-Client-Ip"))
	if sourceIPAddress == nil {
		return true
	}

	for _, IPRange := range s.whitelistRanges {
		if IPRange.Contains(sourceIPAddress) {
			return true
		}
	}
	return false
}

// getAllowedSigners downloads the .allowed_signers file from the root of the
// given repository at the given ref, parses it and returns a list of allowed
// signers.
func (g GitHub) getAllowedSigners(ctx context.Context, owner string,
	repo string, ref string) ([]xssh.AllowedSigner, error) {
	slog.DebugContext(ctx, "Fetching allowed signers",
		slog.String("repository", owner+"/"+repo), slog.String("ref", ref))
	contents, _, err := g.client.Repositories.DownloadContents(ctx, owner, repo, ".allowed_signers",
		&github.RepositoryContentGetOptions{Ref: ref})
	if err != nil {
		return nil, fmt.Errorf("failed to fetch allowed signers from repository: %w", err)
	}
	defer func() {
		err := contents.Close()
		if err != nil {
			slog.ErrorContext(ctx, "Failed to close allowed signers download",
				slog.String("err", err.Error()))
		}
	}()
	return xssh.ReadAllowedSigners(contents)
}

// VerifyCommit takes a github.Commit and list of allowed signers and verifies
// the commit signature against that list.
func VerifyCommit(commit *github.Commit,
	allowedSigners []xssh.AllowedSigner) (ok bool, description string) {
	if !*commit.Verification.Verified {
		description = fmt.Sprintf("Commit %s is %s.", (*commit.SHA)[:7], *commit.Verification.Reason)
		slog.Info("Commit unverified on GitHub",
			slog.String("commit", *commit.SHA), slog.String("error", description))
		return false, description
	}

	signature := []byte(*commit.Verification.Signature)
	message := []byte(*commit.Verification.Payload)
	signerIdentity := *commit.Committer.Email
	// There's an argument that the only timestamp we know is not forged is our
	// own, since if a key has a valid-before option specified we have to assume
	// it's not trustworthy afterwards, at which point an attacker with access
	// to the assumed compromised key could sign a commit with a timestamp prior
	// to valid-before, which would pass validation.
	//
	// We do want to allow pushing old commits, however, so we accept this risk,
	// which is partially mitigated by the above check that GitHub performs,
	// which is done at time of push.
	timestamp := *commit.Committer.Date.GetTime()

	if err := xssh.Verify(message, signature, signerIdentity, allowedSigners, "git", timestamp); err != nil {
		description = fmt.Sprintf("Commit %s has bad signature: %s.", (*commit.SHA)[:7], err.Error())
		slog.Info("Commit has bad signature",
			slog.String("commit", *commit.SHA),
			slog.String("identity", signerIdentity),
			slog.String("error", err.Error()))
		return false, description
	}

	description = fmt.Sprintf("Commit %s has good signature.", (*commit.SHA)[:7])
	slog.Info("Commit has good signature",
		slog.String("identity", signerIdentity),
		slog.String("commit", *commit.SHA))
	return true, description
}

// StatusFromEvent takes a push event, fetches the underlying ref, sends it to
// be verified and then returns a commit status object suitable for posting.
func (g GitHub) StatusFromEvent(ctx context.Context, event *github.PushEvent) *github.RepoStatus {
	if strings.HasPrefix(*event.Ref, "refs/tags/") {
		slog.DebugContext(ctx, "Received tag so skipping status", slog.String("ref", *event.Ref))
		return nil
	}

	// Push events can include things like branch deletion, which aren't
	// relevant for us.
	if *event.Deleted {
		slog.DebugContext(ctx, "Received deletion event so skipping status",
			slog.String("ref", *event.Ref))
		return nil
	}

	getCommitGroup, ctx := errgroup.WithContext(ctx)
	commitChan := make(chan *github.RepositoryCommit, 1)

	getCommitGroup.Go(func() error {
		slog.DebugContext(ctx, "Fetching commit",
			slog.String("repository", *event.Repo.FullName), slog.String("commit", *event.After))
		repositoryCommit, _, err := g.client.Repositories.GetCommit(
			ctx,
			*event.Repo.Owner.Name,
			*event.Repo.Name,
			*event.After,
			nil,
		)

		if *repositoryCommit.SHA != *event.After {
			panic("*repositoryCommit.SHA != *event.After")
		}

		repositoryCommit.Commit.SHA = repositoryCommit.SHA

		commitChan <- repositoryCommit
		return err
	})

	getAllowedSignersGroup, ctx := errgroup.WithContext(ctx)
	allowedSignersChan := make(chan []xssh.AllowedSigner, 1)

	getAllowedSignersGroup.Go(func() error {
		// We get the repository's allowed signers based on the default branch
		// (code-owners-style). This behaviour isn't ideal if the commit is
		// being pushed to the default branch, since it means we are checking
		// against a potentially attacker controlled copy of the list. To
		// mitigate this, we check against the allowed signers as defined by the
		// previous commit of the default branch, as it was before the push. But
		// note that if an attacker can push to the defauly branch regardless of
		// status checks, it is not possible for us to prevent this by marking
		// the commit as having a bad signature -- the best we can to is log it
		// and attach a failed status check.
		ref := "refs/heads/" + *event.Repo.DefaultBranch
		if *event.Ref == ref {
			slog.DebugContext(ctx, "Push is to default branch",
				slog.String("ref", ref), slog.String("commit", *event.After))
			ref = *event.Before
		}

		allowedSigners, err := g.getAllowedSigners(
			ctx,
			*event.Repo.Owner.Name,
			*event.Repo.Name,
			ref)
		allowedSignersChan <- allowedSigners
		return err
	})

	context := new("commit-signature")

	if err := getCommitGroup.Wait(); err != nil {
		description := fmt.Sprintf("Failed to get commit %s.", *event.After)
		slog.ErrorContext(ctx, "Failed to get commit",
			slog.String("commit", *event.After), slog.String("error", err.Error()))

		return &github.RepoStatus{
			State:       new("error"),
			Description: &description,
			Context:     context,
		}
	}

	if err := getAllowedSignersGroup.Wait(); err != nil {
		slog.WarnContext(ctx, "Failed to fetch .allowed_signers",
			slog.String("repository", *event.Repo.FullName), slog.String("error", err.Error()))
		return &github.RepoStatus{
			State:       new("error"),
			Description: new("Failed to get allowed signers"),
			Context:     context,
		}
	}

	repositoryCommit := <-commitChan
	allowedSigners := <-allowedSignersChan

	state := new("failure")
	ok, description := VerifyCommit(repositoryCommit.Commit, allowedSigners)
	if ok {
		state = new("success")
	}

	return &github.RepoStatus{
		State:       state,
		Description: &description,
		Context:     context,
	}
}

// processPushEvent gets the commit signature state for the event and posts it
// to the commit status, i.e. this is primarily a side-effect function.
func (g GitHub) processPushEvent(ctx context.Context, event *github.PushEvent) error {
	status := g.StatusFromEvent(ctx, event)
	if status == nil {
		slog.DebugContext(ctx, "No status created for event")
		return nil
	}
	_, _, err := g.client.Repositories.CreateStatus(
		ctx,
		*event.Repo.Owner.Name,
		*event.Repo.Name,
		*event.After,
		*status,
	)
	if err != nil {
		return fmt.Errorf("failed to post commit status: %w", err)
	}
	return nil
}

// handleWebhook receives webhook events posted to us and kicks off the
// processing of these events. Its role is to sanity-check the incoming payloads
// and then, if deemed acceptable, pass the event off to processPushEvent.
func (s Service) handleWebhook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	if !s.allowedSource(r) {
		slog.WarnContext(ctx, "Rejecting request from unknown source")
		http.Error(w, "Bad source", http.StatusUnauthorized)
		return
	}

	payload, err := github.ValidatePayload(r, s.config.WebhookSecret)
	if err != nil {
		slog.WarnContext(ctx, "Failed to validate payload", slog.String("error", err.Error()))
		http.Error(w, "Failed to validate payload", http.StatusForbidden)
		return
	}

	event, err := github.ParseWebHook(github.WebHookType(r), payload)
	if err != nil {
		slog.ErrorContext(ctx, "Failed to parse payload", slog.String("error", err.Error()))
		http.Error(w, "Failed to parse payload", http.StatusBadRequest)
		return
	}

	switch event := event.(type) {
	case *github.PushEvent:
		slog.InfoContext(ctx, "Received push event",
			slog.String("repository", *event.Repo.FullName),
			slog.Int64("installation_id", *event.Installation.ID),
			slog.String("ref", *event.Ref),
			slog.String("commit", *event.After),
			slog.String("previous_commit", *event.Before))

		ctx = context.WithValue(ctx,
			github.SleepUntilPrimaryRateLimitResetWhenRateLimited, true)

		githubService, err := NewGitHubService(s.config.AppID, *event.Installation.ID, s.config.PrivateKey)
		if err != nil {
			slog.ErrorContext(ctx, "Failed to create GitHub client",
				slog.String("error", err.Error()))
			http.Error(w, "Failed to create GitHub client", http.StatusInternalServerError)
			return
		}

		err = githubService.processPushEvent(ctx, event)
		if err != nil {
			slog.ErrorContext(ctx, "Failed to handle push event",
				slog.String("error", err.Error()))
			http.Error(w, "Failed to handle push event", http.StatusInternalServerError)
		} else {
			if _, err := w.Write([]byte("Event processed successfully.")); err != nil {
				slog.ErrorContext(ctx, "Failed to respond to webhook",
					slog.String("error", err.Error()))
			}
		}
	default:
		slog.WarnContext(ctx, "Received webhook for unexpected event", slog.Any("event", event))
		http.Error(w, "Received webhook for unexpected event", http.StatusBadRequest)
	}
}

// TODO: consider caching.
func NewGitHubService(appID int64, installationID int64, privateKey []byte) (*GitHub, error) {
	itr, err := ghinstallation.New(http.DefaultTransport, appID, installationID, privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to build transport: %w", err)
	}

	client, err := github.NewClient(github.WithTransport(itr))
	if err != nil {
		return nil, fmt.Errorf("failed to create GitHub client: %w", err)
	}

	return new(GitHub{client: client}), nil
}

// Run initialises the service and executes the main event loop, listening for
// commit payloads.
func Run(version string) error {
	config, err := configuration.FromEnv()
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}

	gitHubHookIPRanges, err := getGitHubHookIPRanges(context.Background())
	if err != nil {
		slog.Error("Failed to get IP address ranges for GitHub hooks",
			slog.String("error", err.Error()))
	}
	slog.Debug("Retrieved hook IP address ranges")

	service := Service{
		config:          *config,
		whitelistRanges: gitHubHookIPRanges,
	}

	router := http.NewServeMux()
	router.HandleFunc("POST /api/github/hook", service.handleWebhook)
	router.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {})

	loggingMiddleware := httplog.RequestLogger(slog.Default(), &httplog.Options{
		Schema:            httplog.SchemaOTEL.Concise(true),
		RecoverPanics:     true,
		LogRequestHeaders: []string{"x-forwarded-for"},
	})

	server := &http.Server{
		Addr: config.Address,
		Handler: loggingMiddleware(
			middleware.SetHeader("x-version", version)(
				middleware.AllowContentType("application/json")(
					router,
				),
			),
		),
		ReadHeaderTimeout: 5 * time.Second,
	}

	slog.Info("Listening", slog.String("address", config.Address))
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		slog.Error("Server failed", slog.String("address", config.Address),
			slog.String("error", err.Error()))
		return err
	}

	return nil
}
