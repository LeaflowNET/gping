package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/LeaflowNET/gping/auth"
	"github.com/spf13/pflag"
)

type uninstallPlan struct {
	RealBinary  string
	Symlinks    []string
	PurgeAuth   bool
	PurgeConfig bool
	ConfigDir   string
	ConfigPath  string
	ContextName string
}

// buildUninstallPlan discovers the running gping binary and ONLY those multi-call symlinks
// (gping/ghttp/gmtr/gtcp/gdns) that resolve to the exact same file via os.SameFile.
func buildUninstallPlan(argv0, explicitBinary string, extraDirs []string, cf commonFlags, purgeAuth, purgeConfig bool) (*uninstallPlan, error) {
	exe := strings.TrimSpace(explicitBinary)
	if exe == "" {
		var err error
		exe, err = os.Executable()
		if err != nil {
			exe = argv0
		}
	}
	absExe, err := filepath.Abs(exe)
	if err != nil {
		return nil, fmt.Errorf("resolve executable path: %w", err)
	}
	realExe, err := filepath.EvalSymlinks(absExe)
	if err != nil {
		realExe = absExe
	}
	realInfo, err := os.Stat(realExe)
	if err != nil {
		return nil, fmt.Errorf("stat binary %s: %w", realExe, err)
	}

	dirSet := make(map[string]struct{})
	addDir := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" {
			return
		}
		if abs, aErr := filepath.Abs(d); aErr == nil {
			if realDir, rErr := filepath.EvalSymlinks(abs); rErr == nil {
				abs = realDir
			}
			dirSet[abs] = struct{}{}
		}
	}
	for _, d := range extraDirs {
		addDir(d)
	}
	addDir(filepath.Dir(absExe))
	addDir(filepath.Dir(realExe))
	if argv0 != "" && strings.ContainsRune(argv0, os.PathSeparator) {
		addDir(filepath.Dir(argv0))
	}
	if len(extraDirs) == 0 {
		for _, d := range filepath.SplitList(os.Getenv("PATH")) {
			addDir(d)
		}
	}

	seenLink := make(map[string]struct{})
	var links []string
	for dir := range dirSet {
		for _, alias := range multiCallAliases {
			names := []string{alias}
			if runtime.GOOS == "windows" {
				names = append(names, alias+".exe")
			}
			for _, name := range names {
				cand := filepath.Join(dir, name)
				lInfo, lErr := os.Lstat(cand)
				if lErr != nil || lInfo.Mode()&os.ModeSymlink == 0 {
					continue
				}
				resolved, rErr := filepath.EvalSymlinks(cand)
				if rErr != nil {
					continue
				}
				tInfo, sErr := os.Stat(resolved)
				if sErr != nil || !os.SameFile(realInfo, tInfo) {
					continue
				}
				if _, dup := seenLink[cand]; !dup {
					seenLink[cand] = struct{}{}
					links = append(links, cand)
				}
			}
		}
	}
	sort.Strings(links)

	cfgDir, _ := auth.ConfigDir()
	cfgPath := strings.TrimSpace(cf.configPath)
	if cfgPath == "" {
		cfgPath = strings.TrimSpace(os.Getenv("LEAFLOW_CONFIG"))
	}
	if cfgPath == "" && cfgDir != "" {
		cfgPath = filepath.Join(cfgDir, "config.yaml")
	}
	ctxName := auth.DefaultContextName
	if cfg, cErr := auth.LoadConfig(cf.configPath); cErr == nil {
		ctxName = cfg.CurrentName(cf.ctxName)
	} else if strings.TrimSpace(cf.ctxName) != "" {
		ctxName = strings.TrimSpace(cf.ctxName)
	}

	if err := auth.ValidateContextName(ctxName); err != nil {
		return nil, err
	}
	if purgeConfig {
		purgeAuth = true
	}
	return &uninstallPlan{
		RealBinary:  realExe,
		Symlinks:    links,
		PurgeAuth:   purgeAuth,
		PurgeConfig: purgeConfig,
		ConfigDir:   cfgDir,
		ConfigPath:  cfgPath,
		ContextName: ctxName,
	}, nil
}

func runUninstall(ctx context.Context, binName, argv0 string, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cmdPath := commandDisplay(binName, "uninstall")
	fs := pflag.NewFlagSet(cmdPath, pflag.ContinueOnError)
	var cf commonFlags
	bindCommonFlags(fs, &cf)

	var dirs []string
	var purgeAll, purgeAuth, purgeConfig, dryRun, assumeYes bool
	fs.StringSliceVar(&dirs, "dir", nil, "Additional/explicit symlink search directory (default: binary dir + PATH)")
	fs.BoolVar(&purgeAll, "purge", false, "Also revoke shared leaflow credentials and remove config.yaml/empty config dir (affects leaflow CLI!)")
	fs.BoolVar(&purgeAuth, "purge-auth", false, "Also revoke and delete shared leaflow CLI credentials for the active context")
	fs.BoolVar(&purgeConfig, "purge-config", false, "Also delete shared config.yaml and empty ~/.config/leaflow dir (implies --purge-auth)")
	fs.BoolVar(&dryRun, "dry-run", false, "Show what would be removed without deleting anything")
	fs.BoolVarP(&assumeYes, "yes", "y", false, "Skip interactive confirmation prompt")
	usage := func(w io.Writer) {
		printSubcommandUsage(w, cmdPath, "Remove the gping binary and its multi-call symlinks.", fs)
	}
	if ok, code := parseFlags(fs, args, args, cmdPath, usage, stdout, stderr); !ok {
		return code
	}
	if ok, code := rejectExtraArgs(fs.Args(), args, 0, cmdPath, stderr); !ok {
		return code
	}
	if purgeAll {
		purgeAuth = true
		purgeConfig = true
	}

	plan, err := buildUninstallPlan(argv0, "", dirs, cf, purgeAuth, purgeConfig)
	if err != nil {
		return reportError(stderr, false, err)
	}
	return executeGpingUninstall(ctx, plan, cf, dryRun, assumeYes, stdin, stdout, stderr)
}

func executeGpingUninstall(ctx context.Context, plan *uninstallPlan, cf commonFlags, dryRun, assumeYes bool, stdin io.Reader, stdout, stderr io.Writer) int {
	if dryRun {
		fmt.Fprintln(stdout, "Dry run — would remove:")
		for _, ln := range plan.Symlinks {
			fmt.Fprintf(stdout, "  [symlink] %s\n", ln)
		}
		fmt.Fprintf(stdout, "  [binary]  %s\n", plan.RealBinary)
		if plan.PurgeAuth {
			fmt.Fprintf(stdout, "  [auth]    shared leaflow credentials for context %q (keyring %q + credentials/%s.json)\n",
				plan.ContextName, auth.KeyringService, plan.ContextName)
		} else {
			fmt.Fprintf(stdout, "  [keep]    shared leaflow credentials & %s (pass --purge-auth or --purge to remove)\n", plan.ConfigPath)
		}
		if plan.PurgeConfig {
			fmt.Fprintf(stdout, "  [config]  %s (and empty parent dirs)\n", plan.ConfigPath)
		}
		return ExitOK
	}

	if !assumeYes {
		isInteractive := false
		if f, ok := stdin.(*os.File); ok {
			if fi, err := f.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
				isInteractive = true
			}
		}
		if !isInteractive {
			if plan.PurgeAuth || plan.PurgeConfig {
				return reportUsage(stderr, false, "refusing to purge shared leaflow credentials/config on non-interactive stdin", "pass --yes to confirm")
			}
		} else {
			fmt.Fprintf(stdout, "Will remove %s and %d symlink(s).\n", plan.RealBinary, len(plan.Symlinks))
			if plan.PurgeAuth || plan.PurgeConfig {
				fmt.Fprintf(stdout, "WARNING: --purge-auth/--purge also removes shared `leaflow` CLI credentials/config (context %q).\n", plan.ContextName)
			}
			fmt.Fprint(stdout, "Continue? [y/N]: ")
			var answer string
			_, _ = fmt.Fscanln(stdin, &answer)
			answer = strings.ToLower(strings.TrimSpace(answer))
			if answer != "y" && answer != "yes" {
				fmt.Fprintln(stdout, "Uninstall cancelled.")
				return ExitOK
			}
		}
	}

	var errs []string
	// Remove symlinks and binary BEFORE touching shared leaflow auth/config so an EACCES
	// failure (e.g. missing sudo for /usr/local/bin/gping) never wipes credentials first.
	for _, ln := range plan.Symlinks {
		if err := os.Remove(ln); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Sprintf("remove symlink %s: %v", ln, err))
		} else {
			fmt.Fprintf(stdout, "  removed symlink %s\n", ln)
		}
	}

	binaryRemoved := true
	if err := os.Remove(plan.RealBinary); err != nil && !os.IsNotExist(err) {
		if runtime.GOOS == "windows" {
			fmt.Fprintf(stderr, "note: Windows locks the running executable; remove it manually:\n  del /f %q\n", plan.RealBinary)
		} else {
			binaryRemoved = false
			errs = append(errs, fmt.Sprintf("remove binary %s: %v (try with sudo if installed system-wide)", plan.RealBinary, err))
		}
	} else {
		fmt.Fprintf(stdout, "  removed binary %s\n", plan.RealBinary)
	}

	if !binaryRemoved {
		if plan.PurgeAuth || plan.PurgeConfig {
			fmt.Fprintln(stderr, "aborted purging shared leaflow credentials/config because binary removal failed")
		}
		for _, e := range errs {
			fmt.Fprintf(stderr, "warning: %s\n", e)
		}
		return ExitPartial
	}

	var loadedCfg *auth.LeaflowConfig
	var cfgLoadErr error
	if plan.PurgeAuth || plan.PurgeConfig {
		loadedCfg, cfgLoadErr = auth.LoadConfig(cf.configPath)
	}

	if plan.PurgeAuth {
		if cfgLoadErr == nil {
			if mgr, mErr := auth.NewManager(loadedCfg, cf.ctxName, cf.projectID, nil); mErr == nil {
				mgr.AllowInsecureHTTP = cf.allowInsecureHTTP
				if lErr := mgr.Logout(ctx); lErr != nil {
					errs = append(errs, fmt.Sprintf("clear credentials: %v", lErr))
				} else {
					fmt.Fprintf(stdout, "  cleared shared credentials for context %q\n", plan.ContextName)
				}
			} else {
				errs = append(errs, fmt.Sprintf("init auth manager: %v", mErr))
			}
		} else {
			errs = append(errs, fmt.Sprintf("load config %s for remote token revocation: %v (clearing local credential store anyway)", plan.ConfigPath, cfgLoadErr))
			if store, sErr := auth.NewCredentialStore(plan.ContextName, auth.StorageAuto); sErr == nil {
				if cErr := store.Clear(); cErr != nil {
					errs = append(errs, fmt.Sprintf("clear local credentials: %v", cErr))
				} else {
					fmt.Fprintf(stdout, "  cleared local credentials for context %q\n", plan.ContextName)
				}
			}
		}
		if plan.ConfigDir != "" {
			lockPath := filepath.Join(plan.ConfigDir, "renew."+plan.ContextName+".lock")
			if err := os.Remove(lockPath); err == nil {
				fmt.Fprintf(stdout, "  removed %s\n", lockPath)
			}
		}
	}

	if plan.PurgeConfig {
		otherContexts := findOtherContexts(loadedCfg, plan.ConfigDir, plan.ContextName)
		if len(otherContexts) > 0 {
			fmt.Fprintf(stdout, "  preserved shared %s because other leaflow context(s) still exist: %s\n",
				plan.ConfigPath, strings.Join(otherContexts, ", "))
		} else if plan.ConfigPath != "" {
			if err := os.Remove(plan.ConfigPath); err == nil {
				fmt.Fprintf(stdout, "  removed %s\n", plan.ConfigPath)
			} else if !os.IsNotExist(err) {
				errs = append(errs, fmt.Sprintf("remove %s: %v", plan.ConfigPath, err))
			}
		}
		if plan.ConfigDir != "" {
			// Only remove empty directories so unrelated user files are never deleted.
			_ = os.Remove(filepath.Join(plan.ConfigDir, "credentials"))
			if err := os.Remove(plan.ConfigDir); err == nil {
				fmt.Fprintf(stdout, "  removed empty dir %s\n", plan.ConfigDir)
			}
		}
	}

	if len(errs) > 0 {
		for _, e := range errs {
			fmt.Fprintf(stderr, "warning: %s\n", e)
		}
		return ExitPartial
	}

	fmt.Fprintln(stdout, "Uninstalled gping CLI suite.")
	if !plan.PurgeAuth {
		fmt.Fprintf(stdout, "Shared leaflow CLI credentials/config (%s) were preserved; pass --purge to remove everything.\n", plan.ConfigDir)
	}
	return ExitOK
}

func findOtherContexts(cfg *auth.LeaflowConfig, cfgDir, current string) []string {
	seen := make(map[string]struct{})
	if cfg != nil {
		for name := range cfg.Contexts {
			if name != "" && name != current {
				seen[name] = struct{}{}
			}
		}
	}
	if cfgDir != "" {
		entries, err := os.ReadDir(filepath.Join(cfgDir, "credentials"))
		if err == nil {
			for _, ent := range entries {
				if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
					continue
				}
				name := strings.TrimSuffix(ent.Name(), ".json")
				if name != "" && name != current {
					seen[name] = struct{}{}
				}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
