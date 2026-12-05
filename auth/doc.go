// Package auth implements shared Leaflow CLI authentication and configuration
// compatible byte-for-byte with github.com/LeaflowNET/leaflow (~/.config/leaflow/config.yaml
// and OS keychain / 0600 file fallback).
//
// [*Manager] satisfies [github.com/LeaflowNET/gping.TokenSource] directly:
//
//	cfg, err := auth.LoadConfig("")
//	mgr, err := auth.NewManager(cfg, "", "", nil)
//	client := gping.NewClient(gping.WithTokenSource(mgr))
package auth
