package cli

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func buildTestTarGz(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{
		Name:     name,
		Mode:     0o755,
		Size:     int64(len(content)),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildTestZip(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestFlagErrorsNeverExitSilently(t *testing.T) {
	// Exact regression for `gmtr 223.5.5.5 --1` silently exiting 2 with blank output.
	var out, errBuf bytes.Buffer
	code := Main([]string{"gmtr", "223.5.5.5", "--1"}, "0.3.2", nil, &out, &errBuf)
	if code != ExitUsage {
		t.Fatalf("expected ExitUsage (%d), got %d", ExitUsage, code)
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout on parse error, got %q", out.String())
	}
	errStr := errBuf.String()
	if !strings.Contains(errStr, "error: unknown flag: --1") || !strings.Contains(errStr, "hint:  run 'gmtr --help' for usage") {
		t.Fatalf("unexpected stderr:\n%s", errStr)
	}

	// Structured JSON error envelope on stderr when --json is passed even if flag parsing fails.
	out.Reset()
	errBuf.Reset()
	code = Main([]string{"gmtr", "--json", "223.5.5.5", "--1"}, "0.3.2", nil, &out, &errBuf)
	if code != ExitUsage || out.Len() != 0 {
		t.Fatalf("json parse error: code=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}
	var env struct {
		Error Failure `json:"error"`
	}
	if err := json.Unmarshal(errBuf.Bytes(), &env); err != nil {
		t.Fatalf("expected valid JSON error on stderr: %v\nraw:\n%s", err, errBuf.String())
	}
	if env.Error.Kind != "usage" || env.Error.ExitCode != ExitUsage || !strings.Contains(env.Error.Message, "--1") {
		t.Fatalf("unexpected failure envelope: %+v", env.Error)
	}

	// Every subcommand reports unknown flags and supports --help with ExitOK.
	subcommands := [][]string{
		{"gping"},
		{"ghttp"},
		{"gmtr"},
		{"gtcp"},
		{"gdns"},
		{"gping", "nodes"},
		{"gping", "login"},
		{"gping", "logout"},
		{"gping", "whoami"},
		{"gping", "update"},
		{"gping", "install-links"},
		{"gping", "uninstall"},
	}
	for _, base := range subcommands {
		out.Reset()
		errBuf.Reset()
		bad := append(append([]string{}, base...), "--definitely-bogus")
		if got := Main(bad, "0.3.2", nil, &out, &errBuf); got != ExitUsage {
			t.Errorf("%v: got exit %d, want ExitUsage", bad, got)
		}
		if !strings.Contains(errBuf.String(), "error:") || !strings.Contains(errBuf.String(), "--definitely-bogus") {
			t.Errorf("%v: expected descriptive error on stderr, got %q", bad, errBuf.String())
		}

		out.Reset()
		errBuf.Reset()
		help := append(append([]string{}, base...), "--help")
		if got := Main(help, "0.3.2", nil, &out, &errBuf); got != ExitOK {
			t.Errorf("%v: got exit %d, want ExitOK; stderr=%q", help, got, errBuf.String())
		}
		if !strings.Contains(out.String(), "Usage:") || errBuf.Len() != 0 {
			t.Errorf("%v: expected usage on stdout and empty stderr; out=%q err=%q", help, out.String(), errBuf.String())
		}
	}

	// Unexpected extra positional arguments fail loudly.
	for _, argv := range [][]string{
		{"gping", "nodes", "extra"},
		{"gping", "update", "extra"},
		{"gmtr", "1.1.1.1", "2.2.2.2"},
		{"gdns", "example.com", "AAAA", "extra"},
	} {
		out.Reset()
		errBuf.Reset()
		if got := Main(argv, "0.3.2", nil, &out, &errBuf); got != ExitUsage {
			t.Errorf("%v: got exit %d, want ExitUsage", argv, got)
		}
		if !strings.Contains(errBuf.String(), "unexpected argument") {
			t.Errorf("%v: expected unexpected argument message, got %q", argv, errBuf.String())
		}
	}
}

func TestAPIErrorClassificationMatchesLeaflow(t *testing.T) {
	cases := []struct {
		status   int
		body     string
		wantCode int
		wantKind string
		wantHint string
	}{
		{401, `{"error":{"reason":"UNAUTHENTICATED","message":"missing token"}}`, ExitAuth, "auth", "gping login"},
		{403, `{"error":{"reason":"AUTH_REQUIRED","message":"sign in for HTTP POST"}}`, ExitAuth, "auth", "gping login"},
		{403, `{"error":{"reason":"TARGET_BLOCKED","message":"target blocked"}}`, ExitPermission, "permission", ""},
		{400, `{"error":{"reason":"INVALID_ARGUMENT","message":"bad target"}}`, ExitValidation, "validation", ""},
		{404, `{"error":{"reason":"NOT_FOUND","message":"node missing"}}`, ExitNotFound, "not_found", ""},
		{429, `{"error":{"reason":"RATE_LIMITED","message":"too fast","retry_delay":"12s"}}`, ExitAPI, "rate_limit", "12s"},
	}
	for _, tc := range cases {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/v1/challenge" {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		var out, errBuf bytes.Buffer
		code := Main([]string{"gping", "--anon", "--api", srv.URL, "--json", "1.1.1.1"}, "0.3.2", nil, &out, &errBuf)
		srv.Close()
		if code != tc.wantCode {
			t.Errorf("status=%d: got exit %d, want %d (stderr=%s)", tc.status, code, tc.wantCode, errBuf.String())
			continue
		}
		var env struct {
			Error Failure `json:"error"`
		}
		if err := json.Unmarshal(errBuf.Bytes(), &env); err != nil {
			t.Errorf("status=%d: invalid JSON stderr: %v (%s)", tc.status, err, errBuf.String())
			continue
		}
		if env.Error.Kind != tc.wantKind {
			t.Errorf("status=%d: got kind %q, want %q", tc.status, env.Error.Kind, tc.wantKind)
		}
		if tc.wantHint != "" && !strings.Contains(env.Error.Hint, tc.wantHint) {
			t.Errorf("status=%d: expected hint containing %q, got %q", tc.status, tc.wantHint, env.Error.Hint)
		}
	}
}

func TestUpdateCheckDevAndSymlinkReplacement(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho gping-0.3.2\n")
	goos := runtime.GOOS
	goarch := runtime.GOARCH
	archiveName := releaseArchiveName("0.3.2", goos, goarch)
	var archive []byte
	if goos == "windows" {
		archive = buildTestZip(t, "gping.exe", newBin)
	} else {
		archive = buildTestTarGz(t, "gping", newBin)
	}
	goodSums := fmt.Sprintf("%s  %s\n", sha256Hex(archive), archiveName)

	var apiRateLimited atomic.Bool
	var corruptChecksum atomic.Bool
	var downloadHits atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/releases/latest":
			if apiRateLimited.Load() {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"tag_name":"v0.3.2"}`))
		case "/web/releases/latest":
			w.Header().Set("Location", "https://github.com/LeaflowNET/gping/releases/tag/v0.3.2")
			w.WriteHeader(http.StatusFound)
		case "/download/v0.3.2/" + archiveName:
			downloadHits.Add(1)
			_, _ = w.Write(archive)
		case "/download/v0.3.2/checksums.txt":
			if corruptChecksum.Load() {
				_, _ = w.Write([]byte(strings.Repeat("0", 64) + "  " + archiveName + "\n"))
				return
			}
			_, _ = w.Write([]byte(goodSums))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	realBin := filepath.Join(dir, releaseBinaryName(goos))
	origContent := []byte("old-binary-0.3.1")
	if err := os.WriteFile(realBin, origContent, 0o755); err != nil {
		t.Fatal(err)
	}
	invokePath := realBin
	if goos != "windows" {
		link := filepath.Join(dir, "gmtr")
		if err := os.Symlink(filepath.Base(realBin), link); err != nil {
			t.Fatal(err)
		}
		invokePath = link
	}

	cfg := updateConfig{
		releasesAPI:    srv.URL + "/api/releases/latest",
		releasesWebURL: srv.URL + "/web/releases/latest",
		downloadBase:   srv.URL + "/download",
		goos:           goos,
		goarch:         goarch,
		execPath:       invokePath,
		apiClient:      srv.Client(),
		downloadClient: srv.Client(),
	}

	// 1. Dev build refuses to update without --force or --version.
	var out, errBuf bytes.Buffer
	if code := runUpdateWithConfig(context.Background(), "gping", []string{"--json"}, "dev", cfg, &out, &errBuf); code != ExitOK {
		t.Fatalf("dev update code=%d err=%s", code, errBuf.String())
	}
	var devRes updateResult
	if err := json.Unmarshal(out.Bytes(), &devRes); err != nil || devRes.Available || devRes.Updated || devRes.Note == "" {
		t.Fatalf("unexpected dev result: %+v err=%v raw=%s", devRes, err, out.String())
	}

	// 2. --check reports available update without downloading.
	out.Reset()
	errBuf.Reset()
	if code := runUpdateWithConfig(context.Background(), "gping", []string{"--check"}, "0.3.1", cfg, &out, &errBuf); code != ExitOK {
		t.Fatalf("check code=%d err=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "v0.3.1 -> v0.3.2") || downloadHits.Load() != 0 {
		t.Fatalf("unexpected check output=%q downloads=%d", out.String(), downloadHits.Load())
	}

	// 3. Up-to-date and newer-local checks.
	out.Reset()
	if code := runUpdateWithConfig(context.Background(), "gping", []string{"--check"}, "0.3.2", cfg, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "Already up to date (v0.3.2)") {
		t.Fatalf("up-to-date failed code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := runUpdateWithConfig(context.Background(), "gping", nil, "0.4.0", cfg, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "newer than latest release") {
		t.Fatalf("newer local failed code=%d out=%q", code, out.String())
	}

	// 4. API 403 falls back cleanly to /releases/latest redirect.
	apiRateLimited.Store(true)
	out.Reset()
	if code := runUpdateWithConfig(context.Background(), "gping", []string{"--check"}, "0.3.1", cfg, &out, &errBuf); code != ExitOK || !strings.Contains(out.String(), "v0.3.2") {
		t.Fatalf("redirect fallback failed code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	apiRateLimited.Store(false)

	// 5. Invalid --version rejected before any network call.
	out.Reset()
	errBuf.Reset()
	if code := runUpdateWithConfig(context.Background(), "gping", []string{"--version", "../../evil"}, "0.3.1", cfg, &out, &errBuf); code != ExitUsage {
		t.Fatalf("expected ExitUsage for bad --version, got %d", code)
	}

	// 6. Checksum mismatch aborts without mutating binary or leaving temp files.
	corruptChecksum.Store(true)
	out.Reset()
	errBuf.Reset()
	if code := runUpdateWithConfig(context.Background(), "gmtr", nil, "0.3.1", cfg, &out, &errBuf); code != ExitError {
		t.Fatalf("expected ExitError on checksum mismatch, got %d stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "checksum mismatch") {
		t.Fatalf("expected checksum mismatch error, got %q", errBuf.String())
	}
	got, _ := os.ReadFile(realBin)
	if !bytes.Equal(got, origContent) {
		t.Fatalf("binary was mutated on checksum mismatch!")
	}
	corruptChecksum.Store(false)

	// 7. Full verified update via `gmtr` symlink replaces the REAL binary and preserves symlink.
	out.Reset()
	errBuf.Reset()
	if code := runUpdateWithConfig(context.Background(), "gmtr", nil, "0.3.1", cfg, &out, &errBuf); code != ExitOK {
		t.Fatalf("update failed code=%d stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Updated gping: v0.3.1 -> v0.3.2") {
		t.Fatalf("unexpected update output: %q", out.String())
	}
	got, err := os.ReadFile(realBin)
	if err != nil || !bytes.Equal(got, newBin) {
		t.Fatalf("real binary not updated: got=%q err=%v", string(got), err)
	}
	if goos != "windows" {
		li, lErr := os.Lstat(invokePath)
		if lErr != nil || li.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("expected %s to remain a symlink after update", invokePath)
		}
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover staged temp file: %s", e.Name())
		}
	}

	// 8. Cross-platform zip extraction test.
	zipBytes := buildTestZip(t, "nested/gping.exe", []byte("win-exe-bytes"))
	extracted, err := extractReleaseBinary(zipBytes, "windows")
	if err != nil || string(extracted) != "win-exe-bytes" {
		t.Fatalf("extractReleaseBinary zip failed: got=%q err=%v", string(extracted), err)
	}
}

func TestUpdateUnwritableDirFailsFast(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod 0555 writability test requires non-root Unix")
	}
	roDir := t.TempDir()
	bin := filepath.Join(roDir, "gping")
	if err := os.WriteFile(bin, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o755) })

	var downloadHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/releases/latest" {
			_, _ = w.Write([]byte(`{"tag_name":"v0.3.2"}`))
			return
		}
		downloadHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	cfg := updateConfig{
		releasesAPI:    srv.URL + "/api/releases/latest",
		downloadBase:   srv.URL + "/download",
		execPath:       bin,
		apiClient:      srv.Client(),
		downloadClient: srv.Client(),
	}
	var out, errBuf bytes.Buffer
	code := runUpdateWithConfig(context.Background(), "gping", nil, "0.3.1", cfg, &out, &errBuf)
	if code != ExitPermission {
		t.Fatalf("expected ExitPermission (%d), got %d stderr=%q", ExitPermission, code, errBuf.String())
	}
	if downloadHits.Load() != 0 {
		t.Fatalf("expected zero downloads when directory is read-only, got %d", downloadHits.Load())
	}
	if !strings.Contains(errBuf.String(), "not writable") || !strings.Contains(errBuf.String(), "hint:") {
		t.Fatalf("expected clear writability error + hint, got %q", errBuf.String())
	}
}

func TestResolveUpdateAliasesAndSemver(t *testing.T) {
	for _, argv := range [][]string{
		{"gping", "update", "--check"},
		{"gping", "upgrade", "--check"},
		{"gping", "self-update", "--check"},
		{"gmtr", "update", "--check"},
	} {
		_, act, rest := ResolveInvocation(argv)
		if act != "update" || len(rest) != 1 || rest[0] != "--check" {
			t.Errorf("ResolveInvocation(%v) = (_, %q, %v), want update [--check]", argv, act, rest)
		}
	}
	if cmp, ok := compareSemver("v0.10.0", "v0.3.2"); !ok || cmp <= 0 {
		t.Fatalf("expected 0.10.0 > 0.3.2, got cmp=%d ok=%v", cmp, ok)
	}
	if cmp, ok := compareSemver("0.3.2", "0.3.2-rc.1"); !ok || cmp <= 0 {
		t.Fatalf("expected stable > prerelease, got cmp=%d ok=%v", cmp, ok)
	}
}

func TestDNSRejectsIPLiterals(t *testing.T) {
	for _, argv := range [][]string{
		{"gdns", "1.1.1.1"},
		{"gdns", "223.5.5.5."},
		{"gdns", "2606:4700:4700::1111"},
		{"gdns", "[2606:4700:4700::1111]"},
		{"gping", "dns", "@1.1.1.1", "8.8.8.8"},
	} {
		var out, errBuf bytes.Buffer
		if code := Main(argv, "0.3.3", nil, &out, &errBuf); code != ExitUsage {
			t.Errorf("%v: got exit %d, want ExitUsage; stderr=%q", argv, code, errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "not an IP address") || !strings.Contains(errBuf.String(), "in-addr.arpa") {
			t.Errorf("%v: expected clear DNS IP error + PTR hint, got %q", argv, errBuf.String())
		}
	}

	// Verify resolver IP (@1.1.1.1) with domain and reverse PTR arpa names remain accepted.
	if isIPLiteral("example.com") || isIPLiteral("1.1.1.1.in-addr.arpa") || isIPLiteral("1.0.0.0.ip6.arpa") {
		t.Fatal("valid domain / PTR arpa name misclassified as IP literal")
	}
	if !isIPLiteral("1.1.1.1") || !isIPLiteral("223.5.5.5.") || !isIPLiteral("[::1]") {
		t.Fatal("IP literal not detected")
	}
}
