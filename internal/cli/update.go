package cli

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"
)

var (
	// ErrUpdateFailed reports a network, release metadata, or archive extraction failure.
	ErrUpdateFailed = errors.New("cannot update")

	// ErrChecksumMismatch reports a SHA-256 verification failure against checksums.txt.
	ErrChecksumMismatch = errors.New("checksum mismatch")

	// ErrNotWritable reports that the directory holding the running binary cannot be modified.
	ErrNotWritable = errors.New("cannot replace the running binary")
)

const (
	defaultReleasesAPI    = "https://api.github.com/repos/LeaflowNET/gping/releases/latest"
	defaultReleasesWebURL = "https://github.com/LeaflowNET/gping/releases/latest"
	defaultDownloadBase   = "https://github.com/LeaflowNET/gping/releases/download"
	maxDownloadBytes      = 128 << 20
)

type updateConfig struct {
	releasesAPI    string
	releasesWebURL string
	downloadBase   string
	goos           string
	goarch         string
	execPath       string
	userAgent      string
	apiClient      *http.Client
	downloadClient *http.Client
}

type updateResult struct {
	Current   string `json:"current"`
	Latest    string `json:"latest"`
	Available bool   `json:"available"`
	Updated   bool   `json:"updated,omitempty"`
	Path      string `json:"path,omitempty"`
	Note      string `json:"note,omitempty"`
}

func defaultUpdateConfig(version string) updateConfig {
	return updateConfig{
		releasesAPI:    defaultReleasesAPI,
		releasesWebURL: defaultReleasesWebURL,
		downloadBase:   defaultDownloadBase,
		goos:           runtime.GOOS,
		goarch:         runtime.GOARCH,
		userAgent:      "gping/" + version,
		apiClient:      &http.Client{Timeout: 30 * time.Second},
		downloadClient: &http.Client{Timeout: 5 * time.Minute},
	}
}

func runUpdate(ctx context.Context, binName string, args []string, version string, stdout, stderr io.Writer) int {
	return runUpdateWithConfig(ctx, binName, args, version, defaultUpdateConfig(version), stdout, stderr)
}

func runUpdateWithConfig(ctx context.Context, binName string, args []string, version string, cfg updateConfig, stdout, stderr io.Writer) int {
	cmdPath := commandDisplay(binName, "update")
	fs := pflag.NewFlagSet(cmdPath, pflag.ContinueOnError)

	var checkOnly, force, asJSON bool
	var targetVersion string
	fs.BoolVar(&checkOnly, "check", false, "Report whether an update exists, without installing it")
	fs.StringVar(&targetVersion, "version", "", "Install a specific release tag (e.g. v0.3.2)")
	fs.BoolVar(&force, "force", false, "Reinstall even if already on the target version, or allow replacing a dev build")
	fs.BoolVar(&asJSON, "json", false, "Print update status as JSON")

	usage := func(w io.Writer) {
		summary := strings.TrimSpace(`Replace this gping binary with the latest GitHub release.

Downloads are verified against the release's published checksums.txt before
anything is replaced, and replacement is atomic via rename (leaving sibling
ghttp/gmtr/gtcp/gdns symlinks intact).

If installed through a package manager, update through it instead.`)
		printSubcommandUsage(w, cmdPath, summary, fs)
	}
	if ok, code := parseFlags(fs, args, args, cmdPath, usage, stdout, stderr); !ok {
		return code
	}
	if ok, code := rejectExtraArgs(fs.Args(), args, 0, cmdPath, stderr); !ok {
		return code
	}

	if cfg.goos == "" {
		cfg.goos = runtime.GOOS
	}
	if cfg.goarch == "" {
		cfg.goarch = runtime.GOARCH
	}
	if cfg.apiClient == nil {
		cfg.apiClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.downloadClient == nil {
		cfg.downloadClient = &http.Client{Timeout: 5 * time.Minute}
	}
	if cfg.userAgent == "" {
		cfg.userAgent = "gping/" + version
	}

	explicitVersion := strings.TrimSpace(targetVersion) != ""
	var latestTag string
	var err error
	if explicitVersion {
		latestTag, err = validateReleaseTag(targetVersion)
		if err != nil {
			return reportUsage(stderr, asJSON, err.Error(), "pass a tag like --version v0.3.2")
		}
	} else {
		latestTag, err = fetchLatestVersion(ctx, cfg)
		if err != nil {
			return reportError(stderr, asJSON, err)
		}
	}

	current := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if current == "" {
		current = "dev"
	}
	newest := strings.TrimPrefix(latestTag, "v")

	available := isUpdateAvailable(current, newest, explicitVersion)
	res := updateResult{
		Current:   current,
		Latest:    newest,
		Available: available,
	}

	// Refuse to silently replace a development build unless explicitly asked.
	if current == "dev" && !force && !explicitVersion {
		res.Available = false
		res.Note = "this is a development build; update does nothing (pass --force or --version <tag> to replace)"
		return emitUpdateResult(stdout, asJSON, res, checkOnly, false)
	}

	if checkOnly || (!available && !force) {
		if !checkOnly && !explicitVersion {
			if cmp, ok := compareSemver(current, newest); ok && cmp > 0 {
				res.Note = fmt.Sprintf("installed version (v%s) is newer than latest release (v%s)", current, newest)
			}
		}
		return emitUpdateResult(stdout, asJSON, res, checkOnly, false)
	}

	updatedPath, err := replaceSelf(ctx, cfg, latestTag)
	if err != nil {
		return reportError(stderr, asJSON, err)
	}

	res.Updated = true
	res.Path = updatedPath
	return emitUpdateResult(stdout, asJSON, res, checkOnly, force)
}

func emitUpdateResult(stdout io.Writer, asJSON bool, res updateResult, checkOnly, forced bool) int {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return ExitOK
	}

	switch {
	case res.Updated:
		if res.Current == res.Latest && forced {
			fmt.Fprintf(stdout, "Reinstalled gping %s (%s)\n", formatTag(res.Latest), res.Path)
		} else {
			fmt.Fprintf(stdout, "Updated gping: %s -> %s (%s)\n", formatTag(res.Current), formatTag(res.Latest), res.Path)
		}
	case res.Current == "dev" && res.Note != "":
		fmt.Fprintf(stdout, "Development build (dev); latest release is %s.\n", formatTag(res.Latest))
		fmt.Fprintln(stdout, "hint:  pass --force or --version <tag> to replace this binary")
	case res.Available && checkOnly:
		fmt.Fprintf(stdout, "Update available: %s -> %s\n", formatTag(res.Current), formatTag(res.Latest))
		fmt.Fprintln(stdout, "hint:  run 'gping update' to install")
	case res.Note != "":
		fmt.Fprintf(stdout, "Already up to date (%s): %s.\n", formatTag(res.Current), res.Note)
	default:
		fmt.Fprintf(stdout, "Already up to date (%s).\n", formatTag(res.Current))
	}
	return ExitOK
}

func formatTag(ver string) string {
	ver = strings.TrimSpace(ver)
	if ver == "" || ver == "dev" || strings.HasPrefix(ver, "v") {
		return ver
	}
	return "v" + ver
}

func validateReleaseTag(raw string) (string, error) {
	tag := strings.TrimSpace(raw)
	if tag == "" {
		return "", errors.New("invalid --version: cannot be empty")
	}
	if !strings.HasPrefix(tag, "v") {
		tag = "v" + tag
	}
	if len(tag) < 2 || tag[1] < '0' || tag[1] > '9' {
		return "", fmt.Errorf("invalid --version %q (expected semver tag like v0.3.2)", raw)
	}
	if strings.Contains(tag, "..") {
		return "", fmt.Errorf("invalid --version %q", raw)
	}
	for i := 1; i < len(tag); i++ {
		c := tag[i]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			c == '.' || c == '-' || c == '+'
		if !ok {
			return "", fmt.Errorf("invalid --version %q: illegal character %q", raw, c)
		}
	}
	return tag, nil
}

func isUpdateAvailable(current, target string, explicit bool) bool {
	if current == target {
		return false
	}
	if explicit {
		return true
	}
	if cmp, ok := compareSemver(target, current); ok {
		return cmp > 0
	}
	return current != target
}

func compareSemver(a, b string) (int, bool) {
	pa, okA := parseSemver(a)
	pb, okB := parseSemver(b)
	if !okA || !okB {
		return 0, false
	}
	for i := range 3 {
		if pa.core[i] < pb.core[i] {
			return -1, true
		}
		if pa.core[i] > pb.core[i] {
			return 1, true
		}
	}
	switch {
	case pa.pre == "" && pb.pre == "":
		return 0, true
	case pa.pre == "":
		return 1, true
	case pb.pre == "":
		return -1, true
	default:
		return comparePrerelease(pa.pre, pb.pre), true
	}
}

type semverParts struct {
	core [3]int
	pre  string
}

func parseSemver(raw string) (semverParts, bool) {
	s := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	var pre string
	if i := strings.IndexByte(s, '-'); i >= 0 {
		pre = s[i+1:]
		s = s[:i]
	}
	segs := strings.Split(s, ".")
	if len(segs) != 3 {
		return semverParts{}, false
	}
	var out semverParts
	out.pre = pre
	for i := range 3 {
		if segs[i] == "" {
			return semverParts{}, false
		}
		n, err := strconv.Atoi(segs[i])
		if err != nil || n < 0 {
			return semverParts{}, false
		}
		out.core[i] = n
	}
	return out, true
}

func comparePrerelease(a, b string) int {
	sa := strings.Split(a, ".")
	sb := strings.Split(b, ".")
	n := len(sa)
	if len(sb) < n {
		n = len(sb)
	}
	for i := range n {
		if sa[i] == sb[i] {
			continue
		}
		na, errA := strconv.Atoi(sa[i])
		nb, errB := strconv.Atoi(sb[i])
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1
			}
			return 1
		case errA == nil:
			return -1
		case errB == nil:
			return 1
		case sa[i] < sb[i]:
			return -1
		default:
			return 1
		}
	}
	switch {
	case len(sa) < len(sb):
		return -1
	case len(sa) > len(sb):
		return 1
	default:
		return 0
	}
}

func fetchLatestVersion(ctx context.Context, cfg updateConfig) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.releasesAPI, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUpdateFailed, err)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", cfg.userAgent)

	resp, err := cfg.apiClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUpdateFailed, err)
	}
	defer resp.Body.Close()

	// Fall back to github.com /releases/latest redirect when unauthenticated API quota is hit.
	if (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusTooManyRequests) && cfg.releasesWebURL != "" {
		if tag, fbErr := fetchLatestVersionViaRedirect(ctx, cfg); fbErr == nil {
			return tag, nil
		}
	}

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: the releases API returned HTTP %d", ErrUpdateFailed, resp.StatusCode)
	}

	var release struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&release); err != nil {
		return "", fmt.Errorf("%w: %v", ErrUpdateFailed, err)
	}
	if strings.TrimSpace(release.TagName) == "" {
		return "", fmt.Errorf("%w: no release found", ErrUpdateFailed)
	}
	tag, err := validateReleaseTag(release.TagName)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUpdateFailed, err)
	}
	return tag, nil
}

func fetchLatestVersionViaRedirect(ctx context.Context, cfg updateConfig) (string, error) {
	noRedirect := *cfg.apiClient
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cfg.releasesWebURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", cfg.userAgent)

	resp, err := noRedirect.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	loc := strings.TrimSpace(resp.Header.Get("Location"))
	if loc == "" {
		return "", errors.New("missing redirect location")
	}
	u, err := url.Parse(loc)
	if err != nil {
		return "", err
	}
	_, after, ok := strings.Cut(u.Path, "/releases/tag/")
	if !ok {
		return "", errors.New("unexpected redirect location")
	}
	tagRaw := strings.Trim(strings.SplitN(after, "/", 2)[0], "/")
	return validateReleaseTag(tagRaw)
}

func replaceSelf(ctx context.Context, cfg updateConfig, versionTag string) (string, error) {
	self := strings.TrimSpace(cfg.execPath)
	if self == "" {
		var err error
		self, err = os.Executable()
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrUpdateFailed, err)
		}
	}
	absSelf, err := filepath.Abs(self)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUpdateFailed, err)
	}
	self = absSelf

	// Resolve symlinks so running `gmtr update` or `ghttp update` replaces the
	// real `gping` binary rather than clobbering a multi-call symlink.
	if resolved, rErr := filepath.EvalSymlinks(self); rErr == nil {
		self = resolved
	}

	dir := filepath.Dir(self)
	// Verify writability and sweep Windows leftovers before pulling the archive.
	if err := checkWritable(dir); err != nil {
		return "", err
	}
	if err := sweep(self); err != nil {
		return "", err
	}

	number := strings.TrimPrefix(versionTag, "v")
	name := releaseArchiveName(number, cfg.goos, cfg.goarch)
	base := strings.TrimRight(cfg.downloadBase, "/") + "/" + versionTag

	archive, err := downloadBytes(ctx, cfg.downloadClient, cfg.userAgent, base+"/"+name)
	if err != nil {
		return "", err
	}
	sums, err := downloadBytes(ctx, cfg.downloadClient, cfg.userAgent, base+"/checksums.txt")
	if err != nil {
		return "", err
	}
	if err := verifyChecksum(archive, sums, name); err != nil {
		return "", err
	}

	binary, err := extractReleaseBinary(archive, cfg.goos)
	if err != nil {
		return "", err
	}
	if len(binary) == 0 {
		return "", fmt.Errorf("%w: extracted binary is empty", ErrUpdateFailed)
	}

	if err := stageAndReplace(self, binary); err != nil {
		return "", err
	}
	return self, nil
}

func stageAndReplace(self string, binary []byte) error {
	dir := filepath.Dir(self)
	tmp, err := os.CreateTemp(dir, ".gping-update-*.tmp")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotWritable, err)
	}
	staged := tmp.Name()
	cleanup := func(cause error) error {
		if rErr := os.Remove(staged); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
			return errors.Join(cause, rErr)
		}
		return cause
	}

	if _, err := tmp.Write(binary); err != nil {
		_ = tmp.Close()
		return cleanup(fmt.Errorf("%w: %v", ErrNotWritable, err))
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return cleanup(fmt.Errorf("%w: %v", ErrNotWritable, err))
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return cleanup(fmt.Errorf("%w: %v", ErrNotWritable, err))
	}
	if err := tmp.Close(); err != nil {
		return cleanup(fmt.Errorf("%w: %v", ErrNotWritable, err))
	}

	if err := replaceBinary(self, staged); err != nil {
		return cleanup(err)
	}
	return nil
}

func releaseArchiveName(number, goos, goarch string) string {
	ext := "tar.gz"
	if goos == "windows" {
		ext = "zip"
	}
	return fmt.Sprintf("gping_%s_%s_%s.%s", number, goos, goarch, ext)
}

func releaseBinaryName(goos string) string {
	if goos == "windows" {
		return "gping.exe"
	}
	return "gping"
}

func checkWritable(dir string) error {
	probe, err := os.CreateTemp(dir, ".gping-update-*")
	if err != nil {
		return fmt.Errorf("%w: %s is not writable; update through whatever installed it", ErrNotWritable, dir)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

func downloadBytes(ctx context.Context, client *http.Client, userAgent, targetURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpdateFailed, err)
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpdateFailed, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s returned HTTP %d", ErrUpdateFailed, targetURL, resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownloadBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpdateFailed, err)
	}
	if len(data) > maxDownloadBytes {
		return nil, fmt.Errorf("%w: %s exceeds maximum allowed size (%d bytes)", ErrUpdateFailed, targetURL, maxDownloadBytes)
	}
	return data, nil
}

func verifyChecksum(archive, sums []byte, name string) error {
	sum := sha256.Sum256(archive)
	actual := hex.EncodeToString(sum[:])

	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		if strings.TrimPrefix(fields[1], "*") != name {
			continue
		}
		expected := strings.ToLower(fields[0])
		if len(expected) != len(actual) || subtle.ConstantTimeCompare([]byte(expected), []byte(actual)) != 1 {
			return fmt.Errorf("%w for %s: expected %s, got %s", ErrChecksumMismatch, name, expected, actual)
		}
		return nil
	}
	return fmt.Errorf("%w: no checksum published for %s", ErrUpdateFailed, name)
}

func extractReleaseBinary(archive []byte, goos string) ([]byte, error) {
	want := releaseBinaryName(goos)
	if goos == "windows" {
		return extractZipBinary(archive, want)
	}
	return extractTarBinary(archive, want)
}

func archiveEntryBase(name string) string {
	return path.Base(strings.ReplaceAll(name, "\\", "/"))
}

func extractZipBinary(archive []byte, want string) ([]byte, error) {
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpdateFailed, err)
	}
	for _, f := range reader.File {
		if f.FileInfo().IsDir() || !f.Mode().IsRegular() || archiveEntryBase(f.Name) != want {
			continue
		}
		opened, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUpdateFailed, err)
		}
		data, rErr := io.ReadAll(io.LimitReader(opened, maxDownloadBytes+1))
		_ = opened.Close()
		if rErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrUpdateFailed, rErr)
		}
		if len(data) > maxDownloadBytes {
			return nil, fmt.Errorf("%w: extracted %s exceeds maximum allowed size", ErrUpdateFailed, want)
		}
		return data, nil
	}
	return nil, fmt.Errorf("%w: the archive contains no %s", ErrUpdateFailed, want)
}

func extractTarBinary(archive []byte, want string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpdateFailed, err)
	}
	defer gz.Close()

	reader := tar.NewReader(gz)
	for {
		hdr, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrUpdateFailed, err)
		}
		if hdr.Typeflag != tar.TypeReg || archiveEntryBase(hdr.Name) != want {
			continue
		}
		data, rErr := io.ReadAll(io.LimitReader(reader, maxDownloadBytes+1))
		if rErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrUpdateFailed, rErr)
		}
		if len(data) > maxDownloadBytes {
			return nil, fmt.Errorf("%w: extracted %s exceeds maximum allowed size", ErrUpdateFailed, want)
		}
		return data, nil
	}
	return nil, fmt.Errorf("%w: the archive contains no %s", ErrUpdateFailed, want)
}
