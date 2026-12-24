# Commit Signature Verifier

Verify Git commit signatures on GitHub independently of GitHub's check.

This might be useful if you don't trust the integrity of a user's account or want to enforce signing from a set of known good keys (like those residing on hardware devices).

The application waits to be called by a push event webhook payload. It then fetches the commit corresponding to that payload and verifies its signature, writing the verification result to the commit as a status check.

## Supported Signature Types

* [x] SSH,
* [ ] PGP.

## Permissions

The application requires the following permissions:
* metadata access (mandatory, every application requires this),
* read and write access to commit statuses, in order to write the verification status,
* read-only access to repository contents, in order to subscribe to push events and get commits to verify their signature.

## Usage

### Repository Configuration

Add a `.allowed_signers` file to the root of the repository on the default branch.

Then install the application from [github.com/apps/commit-signature-verifier](https://github.com/apps/commit-signature-verifier).

### Service Configuration

We expect the following environment variables to be set:

* for GitHub:
  * `CLIENT_ID`, the GitHub app client ID,
  * `PRIVATE_KEY`, the GitHub app private key,
  * `WEBHOOK_SECRET`, the secret used to validate webhook payloads,
  * `STATUS_CHECK_LABEL`, the string to identify the status check on GitHub (optional, defaults to "Commit Signature")
* and for the server:
  * `ADDRESS`, the address to listen on (optional and defaults to `localhost:8080`).

### Compilation

```shell
make build
```

### Running

```shell
go run cmd/main.go
# or, if compiled,
./bin/commit-signature-verifier
```

Or,

```shell
make image
podman run -e=CLIENT_ID -e=PRIVATE_KEY -e=WEBHOOK_SECRET -it -p 8080:8080 commit-signature-verifier
```
to run in a container.

## Testing

### Unit Tests

```
make test
```

### "Integration" Tests

Set up a reverse tunnel to proxy traffic to the local application with
```shell
ssh -R 80:localhost:8080 localhost.run
```
or similar.
Then add the proxy URL as the webhook URL in the application settings.

## Deploying

### GitHub

Visit https://github.com/settings/apps and create a new GitHub app.
Generate a webhook secret and enter it.

Under "Permissions", set:
* "Commit statuses" to "Read and Write",
* "Contents" to "Read-only".

Under "Subscribe to events", select "Push".

On creation, generate a private key.

### Fly

If using a custom application name
```shell
fly apps create commit-signature-verifier-staging  # for example
fly secrets set --app commit-signature-verifier-staging CLIENT_ID=$CLIENT_ID
fly secrets set --app commit-signature-verifier-staging PRIVATE_KEY=$PRIVATE_KEY
fly secrets set --app commit-signature-verifier-staging WEBHOOK_SECRET=$WEBHOOK_SECRET
fly secrets set --app commit-signature-verifier-staging STATUS_CHECK_LABEL=$STATUS_CHECK_LABEL
make deploy-staging
```
else

```shell
fly launch --no-deploy
fly secrets set CLIENT_ID=$CLIENT_ID
fly secrets set PRIVATE_KEY=$PRIVATE_KEY
fly secrets set WEBHOOK_SECRET=$WEBHOOK_SECRET
make deploy
```
