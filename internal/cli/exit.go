package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/LeaflowNET/gping"
	"github.com/LeaflowNET/gping/auth"
	"github.com/spf13/pflag"
)

// Exit codes match the leaflow CLI contract so scripts and wrappers can
// distinguish usage, auth, permission, validation, and API failures without
// parsing prose.
const (
	ExitOK = 0

	// ExitPartial reports a completed probe where one or more nodes failed,
	// or an unclassified runtime error (aliased as ExitError).
	ExitPartial = 1
	ExitError   = 1

	// ExitUsage is a malformed command line: unknown flag, wrong arity, invalid combination.
	ExitUsage = 2

	// ExitAuth means no usable credentials or authentication is required.
	ExitAuth = 3

	// ExitPermission means the caller or filesystem refused the action.
	ExitPermission = 4

	// ExitNotFound means the requested resource does not exist.
	ExitNotFound = 5

	// ExitValidation is a service-side or request validation failure.
	ExitValidation = 6

	// ExitAPI is a service-side refusal not covered above (e.g. rate limit, 5xx).
	ExitAPI = 7

	// ExitInterrupted follows the POSIX convention of 128 + SIGINT.
	ExitInterrupted = 130
)

// Failure is the machine-readable error envelope emitted on stderr when --json is requested.
type Failure struct {
	Kind     string `json:"kind"`
	Code     string `json:"code,omitempty"`
	Status   int    `json:"status,omitempty"`
	Message  string `json:"message"`
	Hint     string `json:"hint,omitempty"`
	ExitCode int    `json:"exit_code"`
}

func classifyError(err error) Failure {
	if err == nil {
		return Failure{ExitCode: ExitOK}
	}

	var apiErr *gping.APIError

	switch {
	case errors.Is(err, context.Canceled):
		return Failure{
			Kind:     "interrupted",
			Message:  "interrupted",
			ExitCode: ExitInterrupted,
		}

	case errors.Is(err, context.DeadlineExceeded):
		return Failure{
			Kind:     "timeout",
			Message:  err.Error(),
			Hint:     "check network connectivity or retry in a moment",
			ExitCode: ExitError,
		}

	case errors.Is(err, auth.ErrNoCredentials):
		return Failure{
			Kind:     "auth",
			Message:  "not logged in",
			Hint:     "run 'gping login' (or 'leaflow login')",
			ExitCode: ExitAuth,
		}

	case errors.Is(err, auth.ErrNeedProject):
		return Failure{
			Kind:     "auth",
			Message:  "no project selected",
			Hint:     "pass --project <id> or set LEAFLOW_PROJECT",
			ExitCode: ExitAuth,
		}

	case errors.Is(err, auth.ErrAccountTokenInCI):
		return Failure{
			Kind:     "auth",
			Message:  err.Error(),
			Hint:     "run 'gping login' interactively or pass --anon for public probes",
			ExitCode: ExitAuth,
		}

	case errors.Is(err, auth.ErrNotAMember):
		return Failure{
			Kind:     "permission",
			Message:  err.Error(),
			Hint:     "run 'leaflow project list' to verify project access",
			ExitCode: ExitPermission,
		}

	case errors.Is(err, gping.ErrRealtimeAuthFailed):
		return Failure{
			Kind:     "auth",
			Message:  err.Error(),
			Hint:     "run 'gping login' to refresh credentials",
			ExitCode: ExitAuth,
		}

	case errors.Is(err, ErrNotWritable):
		return Failure{
			Kind:     "permission",
			Message:  err.Error(),
			Hint:     "update through the package manager that installed gping, or rerun with elevated permissions",
			ExitCode: ExitPermission,
		}

	case errors.Is(err, ErrChecksumMismatch):
		return Failure{
			Kind:     "integrity",
			Message:  err.Error(),
			Hint:     "inspect published checksums at https://github.com/LeaflowNET/gping/releases before retrying",
			ExitCode: ExitError,
		}

	case errors.Is(err, ErrUpdateFailed):
		return Failure{
			Kind:     "update",
			Message:  err.Error(),
			ExitCode: ExitError,
		}

	case errors.As(err, &apiErr):
		return classifyAPIError(apiErr)
	}

	return Failure{
		Kind:     "error",
		Message:  err.Error(),
		ExitCode: ExitError,
	}
}

func classifyAPIError(err *gping.APIError) Failure {
	code := strings.TrimSpace(err.Reason)
	if code == "" {
		code = strings.TrimSpace(err.Status)
	}
	f := Failure{
		Kind:     "api",
		Code:     code,
		Status:   err.HTTPStatus,
		Message:  err.Error(),
		ExitCode: ExitAPI,
	}

	reasonUpper := strings.ToUpper(strings.TrimSpace(err.Reason))
	switch {
	case err.HTTPStatus == http.StatusUnauthorized || reasonUpper == "UNAUTHENTICATED" || reasonUpper == "AUTH_REQUIRED":
		f.Kind = "auth"
		f.Hint = "run 'gping login' (or 'leaflow login')"
		f.ExitCode = ExitAuth
	case err.HTTPStatus == http.StatusForbidden:
		f.Kind = "permission"
		f.ExitCode = ExitPermission
		if reasonUpper == "NOT_A_MEMBER" {
			f.Hint = "run 'leaflow project list'"
		}
	case err.HTTPStatus == http.StatusNotFound:
		f.Kind = "not_found"
		f.ExitCode = ExitNotFound
	case err.HTTPStatus == http.StatusBadRequest || err.HTTPStatus == http.StatusUnprocessableEntity:
		f.Kind = "validation"
		f.ExitCode = ExitValidation
	case err.HTTPStatus == http.StatusTooManyRequests:
		f.Kind = "rate_limit"
		f.ExitCode = ExitAPI
		if strings.TrimSpace(err.RetryDelay) != "" {
			f.Hint = fmt.Sprintf("retry after %s, or run 'gping login' for higher quota", strings.TrimSpace(err.RetryDelay))
		} else {
			f.Hint = "wait a moment and retry, or run 'gping login' for higher quota"
		}
	}

	return f
}

func writeFailure(stderr io.Writer, asJSON bool, f Failure) int {
	if f.ExitCode == ExitInterrupted {
		return ExitInterrupted
	}
	if asJSON {
		enc := json.NewEncoder(stderr)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{"error": f}); err == nil {
			return f.ExitCode
		}
	}
	fmt.Fprintln(stderr, "error:", f.Message)
	if f.Hint != "" {
		fmt.Fprintln(stderr, "hint: ", f.Hint)
	}
	return f.ExitCode
}

func reportError(stderr io.Writer, asJSON bool, err error) int {
	return writeFailure(stderr, asJSON, classifyError(err))
}

func reportUsage(stderr io.Writer, asJSON bool, message, hint string) int {
	return writeFailure(stderr, asJSON, Failure{
		Kind:     "usage",
		Message:  message,
		Hint:     hint,
		ExitCode: ExitUsage,
	})
}

// hasJSONFlag inspects raw arguments prior to flag parsing so parse failures
// still emit a structured JSON error envelope when --json was requested.
func hasJSONFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "--json" {
			return true
		}
		if v, ok := strings.CutPrefix(a, "--json="); ok {
			v = strings.ToLower(strings.TrimSpace(v))
			return v != "false" && v != "0" && v != ""
		}
	}
	return false
}

// commandDisplay formats the invocation path as the user actually ran it
// (e.g. "gmtr" instead of "gmtr mtr", "gping mtr" for explicit subcommands).
func commandDisplay(binName, action string) string {
	if binName == "" {
		binName = "gping"
	}
	if binName == "g"+action || (binName == "gping" && action == "ping") {
		return binName
	}
	return binName + " " + action
}

// parseFlags parses a pflag.FlagSet with consistent help handling and clear
// stderr diagnostics. pflag with ContinueOnError does NOT print parse errors
// on its own, so every subcommand must route through parseFlags.
func parseFlags(fs *pflag.FlagSet, rawArgs, parseArgs []string, helpCmd string, usageFn func(io.Writer), stdout, stderr io.Writer) (ok bool, exitCode int) {
	if fs.Lookup("help") == nil {
		fs.BoolP("help", "h", false, "Show help")
	}
	fs.SetOutput(io.Discard)
	if err := fs.Parse(parseArgs); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			usageFn(stdout)
			return false, ExitOK
		}
		return false, reportUsage(stderr, hasJSONFlag(rawArgs), err.Error(), fmt.Sprintf("run '%s --help' for usage", helpCmd))
	}
	if f := fs.Lookup("help"); f != nil && f.Changed && f.Value.String() == "true" {
		usageFn(stdout)
		return false, ExitOK
	}
	return true, ExitOK
}

func rejectExtraArgs(pos, rawArgs []string, max int, helpCmd string, stderr io.Writer) (ok bool, exitCode int) {
	if len(pos) <= max {
		return true, ExitOK
	}
	extra := strings.Join(pos[max:], " ")
	return false, reportUsage(stderr, hasJSONFlag(rawArgs), fmt.Sprintf("unexpected argument(s): %s", extra), fmt.Sprintf("run '%s --help' for usage", helpCmd))
}

func printSubcommandUsage(w io.Writer, cmdPath, summary string, fs *pflag.FlagSet) {
	if summary != "" {
		fmt.Fprintf(w, "%s\n\n", summary)
	}
	fmt.Fprintf(w, "Usage: %s [flags]\n\nFlags:\n", cmdPath)
	fs.SetOutput(w)
	fs.PrintDefaults()
}
