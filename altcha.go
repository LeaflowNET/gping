package gping

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"time"

	altcha "github.com/altcha-org/altcha-lib-go/v2"
)

const altchaHeaderName = "X-Altcha-Payload"

// FetchAndSolveAltcha requests GET <apiBase>/v1/challenge:
//   - HTTP 204 No Content -> verification disabled; returns ("", nil).
//   - HTTP 200 OK -> solves the standard Altcha v2 challenge across parallel CPU workers
//     and returns the Base64-encoded payload for the X-Altcha-Payload request header.
func FetchAndSolveAltcha(ctx context.Context, client *http.Client, apiBase, bearerToken string) (string, error) {
	return fetchAndSolveAltcha(ctx, client, apiBase, bearerToken, false)
}

func fetchAndSolveAltcha(ctx context.Context, client *http.Client, apiBase, bearerToken string, allowInsecureHTTP bool) (string, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	u := strings.TrimRight(apiBase, "/") + "/v1/challenge"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	if tok := strings.TrimSpace(bearerToken); tok != "" {
		if err := validateSafeHTTPURL(u, allowInsecureHTTP); err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch verification challenge: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNoContent {
		return "", nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return "", fmt.Errorf("read verification challenge: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", parseAPIError(resp.StatusCode, body)
	}

	var ch altcha.Challenge
	if err := json.Unmarshal(body, &ch); err != nil {
		return "", fmt.Errorf("decode verification challenge: %w", err)
	}
	if strings.TrimSpace(ch.Parameters.Algorithm) == "" || strings.TrimSpace(ch.Parameters.Nonce) == "" {
		return "", fmt.Errorf("invalid verification challenge payload")
	}
	sol, err := SolveAltchaParallel(ctx, ch, 0)
	if err != nil {
		return "", err
	}
	// Preserve the raw server challenge JSON verbatim so HMAC canonical-JSON
	// verification never drifts on auxiliary data fields.
	encoded, err := json.Marshal(struct {
		Challenge json.RawMessage `json:"challenge"`
		Solution  altcha.Solution `json:"solution"`
	}{
		Challenge: json.RawMessage(body),
		Solution:  *sol,
	})
	if err != nil {
		return "", fmt.Errorf("encode verification payload: %w", err)
	}
	return base64.StdEncoding.EncodeToString(encoded), nil
}

// SolveAltchaParallel solves an Altcha v2 challenge using strided counter goroutines.
func SolveAltchaParallel(ctx context.Context, ch altcha.Challenge, workers int) (*altcha.Solution, error) {
	derive, err := selectAltchaDeriveKey(ch.Parameters.Algorithm)
	if err != nil {
		return nil, err
	}
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
		if workers < 1 {
			workers = 1
		}
		if workers > 8 {
			workers = 8
		}
	}

	stopCh := make(chan struct{})
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(func() { close(stopCh) }) }

	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-stopCh:
		}
	}()

	type outcome struct {
		sol *altcha.Solution
		err error
	}
	resCh := make(chan outcome, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		start := w
		go func() {
			defer wg.Done()
			sol, sErr := altcha.SolveChallenge(altcha.SolveChallengeOptions{
				Challenge:    ch,
				CounterStart: start,
				CounterStep:  workers,
				DeriveKey:    derive,
				StopChan:     stopCh,
				Timeout:      30 * time.Second,
			})
			if sol != nil || sErr != nil {
				stop()
				resCh <- outcome{sol: sol, err: sErr}
			}
		}()
	}
	wg.Wait()
	stop()
	close(resCh)

	var firstErr error
	for o := range resCh {
		if o.sol != nil {
			return o.sol, nil
		}
		if o.err != nil && firstErr == nil {
			firstErr = o.err
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if firstErr != nil {
		return nil, fmt.Errorf("solve verification challenge: %w", firstErr)
	}
	return nil, fmt.Errorf("verification challenge solver timed out")
}

func selectAltchaDeriveKey(alg string) (altcha.DeriveKeyFunc, error) {
	up := strings.ToUpper(strings.TrimSpace(alg))
	switch {
	case strings.HasPrefix(up, "PBKDF2"):
		return altcha.DeriveKeyPBKDF2(), nil
	case strings.HasPrefix(up, "SHA"):
		return altcha.DeriveKeySHA(), nil
	case strings.HasPrefix(up, "SCRYPT"):
		return altcha.DeriveKeyScrypt(), nil
	case strings.HasPrefix(up, "ARGON2"):
		return altcha.DeriveKeyArgon2id(), nil
	default:
		return nil, fmt.Errorf("unsupported Altcha algorithm %q", alg)
	}
}

func isRetryableAltchaReason(reason string) bool {
	switch strings.ToUpper(strings.TrimSpace(reason)) {
	case "ALTCHA_REQUIRED", "ALTCHA_EXPIRED", "ALTCHA_REPLAYED":
		return true
	default:
		return false
	}
}
