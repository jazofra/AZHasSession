package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

const (
	graphBase  = "https://graph.microsoft.com/v1.0"
	maxRetries = 5
)

type graphClient struct {
	cred  *azidentity.ClientSecretCredential
	http  *http.Client
	token string
	exp   time.Time
}

func newGraphClient(ctx context.Context, tenant, appID, secret string) (*graphClient, error) {
	cred, err := azidentity.NewClientSecretCredential(tenant, appID, secret, nil)
	if err != nil {
		return nil, err
	}
	gc := &graphClient{cred: cred, http: &http.Client{Timeout: 240 * time.Second}}
	if err := gc.refresh(ctx); err != nil {
		return nil, err
	}
	return gc, nil
}

func (g *graphClient) refresh(ctx context.Context) error {
	tk, err := g.cred.GetToken(ctx, policy.TokenRequestOptions{
		Scopes: []string{"https://graph.microsoft.com/.default"},
	})
	if err != nil {
		return err
	}
	g.token = tk.Token
	g.exp = tk.ExpiresOn
	return nil
}

// do issues a Graph request, refreshing the token near expiry and honoring 429
// Retry-After (advanced hunting throttles at ~45 calls/min, 1500/hour).
func (g *graphClient) do(ctx context.Context, method, url string, body []byte) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		if time.Until(g.exp) < time.Minute {
			if err := g.refresh(ctx); err != nil {
				return nil, err
			}
		}
		var rdr io.Reader
		if body != nil {
			rdr = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, url, rdr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+g.token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := g.http.Do(req)
		if err != nil {
			return nil, err
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests && attempt < maxRetries {
			wait := retryAfter(resp.Header.Get("Retry-After"), attempt)
			fmt.Fprintf(os.Stderr, "429 throttled, backing off %s\n", wait)
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			continue
		}
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("graph %s %s -> %d: %s", method, url, resp.StatusCode, strings.TrimSpace(string(b)))
		}
		return b, nil
	}
}

func retryAfter(header string, attempt int) time.Duration {
	if header != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(header)); err == nil {
			return time.Duration(secs) * time.Second
		}
	}
	return time.Duration(1<<uint(attempt+1)) * time.Second // 2,4,8,16,32s
}

type huntingResponse struct {
	Results []map[string]any `json:"results"`
}

// RunHuntingQuery posts KQL to the Graph advanced-hunting endpoint. Per-query
// caps: last 30 days, 100k rows, 200s execution. Slice the window if you hit them.
func (g *graphClient) RunHuntingQuery(ctx context.Context, kql string) ([]map[string]any, error) {
	body, _ := json.Marshal(map[string]string{"Query": kql})
	raw, err := g.do(ctx, http.MethodPost, graphBase+"/security/runHuntingQuery", body)
	if err != nil {
		return nil, err
	}
	var hr huntingResponse
	if err := json.Unmarshal(raw, &hr); err != nil {
		return nil, err
	}
	return hr.Results, nil
}

type devicePage struct {
	Value []struct {
		ID       string `json:"id"`
		DeviceID string `json:"deviceId"`
	} `json:"value"`
	Next string `json:"@odata.nextLink"`
}

// DeviceMap returns lower(deviceId) -> upper(directory object id), the key
// AzureHound uses for AZDevice nodes. EntraIdDeviceId from the hunting table is
// the deviceId attribute, so this resolves it to the node identity.
// Upstream, reuse AzureHound's existing device enumeration instead of this call.
func (g *graphClient) DeviceMap(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	url := graphBase + "/devices?$select=id,deviceId&$top=999"
	for url != "" {
		raw, err := g.do(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		var p devicePage
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, err
		}
		for _, d := range p.Value {
			if d.DeviceID == "" || d.ID == "" {
				continue
			}
			out[strings.ToLower(d.DeviceID)] = strings.ToUpper(d.ID)
		}
		url = p.Next
	}
	return out, nil
}
