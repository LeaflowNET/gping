// Package gping provides a pure-Go HTTP and WebSocket SDK for running global
// network diagnostics through ping.je (https://api.ping.je) and commercial
// Leaflow Ping (https://ping.leaflow.cloud).
//
// Supported probe types are ICMP ping ([ProbePing]), continuous ping
// ([ProbeContinuousPing]), HTTP/HTTPS including HTTP/3 ([ProbeHTTP]),
// TCP handshake ([ProbeTCP]), DNS lookup over UDP/TCP/DoT ([ProbeDNS]),
// and MTR route trace ([ProbeMTR]).
//
// # Quick Start
//
// Anonymous probing works out of the box with zero configuration:
//
//	client := gping.NewClient()
//	res, err := client.Ping(ctx, "1.1.1.1",
//	    gping.WithCountries("HK", "JP", "SG"),
//	    gping.WithMaxNodes(5),
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
//	fmt.Printf("%d/%d ok · avg=%.2fms · %s\n",
//	    res.Summary.Succeeded, res.Summary.Dispatched, *res.Summary.AvgMs, res.WebURL)
//
// For streaming updates during execution, pass [WithOnEvent] to [Client.Run]
// or any probe helper. For shared Leaflow CLI login credentials (OIDC PKCE,
// Device flow, and OS keychain), see the optional subpackage
// github.com/LeaflowNET/gping/auth.
package gping
