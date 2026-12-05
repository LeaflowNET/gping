package gping_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/LeaflowNET/gping"
)

func ExampleClient_Ping() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	client := gping.NewClient()
	res, err := client.Ping(ctx, "1.1.1.1",
		gping.WithCountries("HK", "JP", "SG"),
		gping.WithMaxNodes(5),
		gping.WithCount(4),
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d/%d ok · %s\n", res.Summary.Succeeded, res.Summary.Dispatched, res.WebURL)
}

func ExampleClient_Run() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	client := gping.NewClient()
	_, err := client.Run(ctx, gping.DispatchRequest{
		ProbeType: gping.ProbeHTTP,
		Target:    "https://example.com",
		Options: &gping.DispatchOptions{
			HTTPVersion: "http3",
			HTTPMethod:  "GET",
		},
	}, gping.WithOnSample(func(sample gping.NodeSample, state *gping.RunState) {
		fmt.Printf("%s succeeded=%v terminal=%v\n", state.NodeDisplayName(sample.NodeID), sample.Succeeded, sample.Terminal)
	}))
	if err != nil {
		log.Fatal(err)
	}
}

func ExampleBuildWebURL() {
	fmt.Println(gping.BuildWebURL("", gping.ProbePing, "1.1.1.1", nil))
	fmt.Println(gping.BuildWebURL("", gping.ProbeDNS, "example.com", &gping.DispatchOptions{
		DNSRecordType: "AAAA",
		DNSTransport:  "dot",
	}))
	// Output:
	// https://ping.je/ping/1.1.1.1
	// https://ping.je/dns/example.com?transport=dot&type=AAAA
}
