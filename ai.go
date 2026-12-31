package ipcheck

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// AIService defines an AI or developer platform endpoint used for reachability checks.
type AIService struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	URL   string `json:"url"`
}

// AIResult captures the outcome of probing a single AI or developer service.
type AIResult struct {
	Key        string `json:"key"`
	Label      string `json:"label"`
	OK         bool   `json:"ok"`
	Status     string `json:"status"`
	StatusCode int    `json:"statusCode,omitempty"`
	LatencyMs  int64  `json:"latencyMs"`
	Detail     string `json:"detail"`
}

var (
	cfChallengeRe = regexp.MustCompile(`(?i)just a moment|cf-browser-verification|challenge-platform`)
	geoBlockRe    = regexp.MustCompile(`(?i)unsupported_country|territory|not available in your country|location is not supported|country_code|region is not supported`)
)

// BuiltinAIServices lists all supported AI and developer platform targets.
var BuiltinAIServices = []AIService{
	{Key: "openai", Label: "OpenAI", URL: "https://api.openai.com/v1/models"},
	{Key: "chatgpt", Label: "ChatGPT Web", URL: "https://chatgpt.com/"},
	{Key: "claude", Label: "Claude", URL: "https://api.anthropic.com/v1/models"},
	{Key: "claude-web", Label: "Claude Web", URL: "https://claude.ai/"},
	{Key: "gemini", Label: "Gemini", URL: "https://generativelanguage.googleapis.com/v1beta/models?key=AIzaSyInvalidTestKey00000000000000000"},
	{Key: "grok", Label: "Grok/xAI", URL: "https://api.x.ai/v1/models"},
	{Key: "perplexity", Label: "Perplexity", URL: "https://www.perplexity.ai/"},
	{Key: "copilot", Label: "GitHub Copilot", URL: "https://api.githubcopilot.com/_ping"},
	{Key: "cursor", Label: "Cursor", URL: "https://api2.cursor.sh/"},
	{Key: "openrouter", Label: "OpenRouter", URL: "https://openrouter.ai/api/v1/models"},
	{Key: "groq", Label: "Groq", URL: "https://api.groq.com/openai/v1/models"},
	{Key: "github", Label: "GitHub", URL: "https://api.github.com/zen"},
}

// DefaultAIServices is the default compact set probed by -ai.
var DefaultAIServices = []string{"openai", "claude", "gemini", "grok", "copilot", "cursor"}

var aiServiceAliases = map[string]string{
	"anthropic":      "claude",
	"claude-code":    "claude",
	"claude-ai":      "claude-web",
	"xai":            "grok",
	"gpt":            "openai",
	"codex":          "openai",
	"google":         "gemini",
	"github-copilot": "copilot",
	"pplx":           "perplexity",
	"or":             "openrouter",
	"gh":             "github",
}

func defaultAIServiceMap() map[string]AIService {
	m := make(map[string]AIService, len(BuiltinAIServices))
	for _, s := range BuiltinAIServices {
		m[s.Key] = s
	}
	return m
}

// ParseAIServices parses a comma-separated list of service keys, "default", or
// "all" into a deduplicated slice of canonical service keys.
func ParseAIServices(spec string) ([]string, error) {
	trimmed := strings.ToLower(strings.TrimSpace(spec))
	if trimmed == "" || trimmed == "default" {
		out := make([]string, len(DefaultAIServices))
		copy(out, DefaultAIServices)
		return out, nil
	}
	if trimmed == "all" {
		out := make([]string, 0, len(BuiltinAIServices))
		for _, s := range BuiltinAIServices {
			out = append(out, s.Key)
		}
		return out, nil
	}

	catalog := defaultAIServiceMap()
	seen := make(map[string]bool)
	var out []string
	for _, raw := range strings.Split(trimmed, ",") {
		key := strings.TrimSpace(raw)
		if key == "" {
			continue
		}
		if alias, ok := aiServiceAliases[key]; ok {
			key = alias
		}
		if _, ok := catalog[key]; !ok {
			return nil, fmt.Errorf("unknown AI service %q (use default, all, or comma-separated keys)", raw)
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	if len(out) == 0 {
		return ParseAIServices("default")
	}
	return out, nil
}

// EvaluateAIResponse classifies an HTTP response for an AI service into
// reachable ("ok"), "geo_blocked", "cf_challenge", "rate_limited", "blocked",
// or "unexpected_status".
func EvaluateAIResponse(serviceKey string, statusCode int, headers http.Header, body string) (ok bool, status, detail string) {
	if isCloudflareChallenge(statusCode, headers, body) {
		return false, "cf_challenge", "Cloudflare challenge (403)"
	}
	if statusCode == http.StatusTooManyRequests {
		return false, "rate_limited", "Rate limited (429)"
	}

	lowerBody := strings.ToLower(body)
	if isServiceReachable(serviceKey, statusCode, lowerBody) {
		return true, "ok", fmt.Sprintf("Reachable (%d)", statusCode)
	}
	if serviceKey == "gemini" && statusCode == http.StatusBadRequest && hasGeoSignature(body, lowerBody) {
		return false, "geo_blocked", "Geo-blocked (400)"
	}
	if statusCode == http.StatusForbidden {
		if serviceKey == "github" && headers != nil && headers.Get("X-RateLimit-Remaining") == "0" {
			return false, "rate_limited", "GitHub rate limited (403)"
		}
		if hasGeoSignature(body, lowerBody) {
			return false, "geo_blocked", "Geo-blocked (403)"
		}
		return false, "blocked", "Blocked (403)"
	}
	return false, "unexpected_status", fmt.Sprintf("HTTP %d", statusCode)
}

func isCloudflareChallenge(statusCode int, headers http.Header, body string) bool {
	if headers != nil && strings.Contains(strings.ToLower(headers.Get("Cf-Mitigated")), "challenge") {
		return true
	}
	return statusCode == http.StatusForbidden && cfChallengeRe.MatchString(body)
}

func hasGeoSignature(body, lowerBody string) bool {
	return geoBlockRe.MatchString(body) ||
		strings.Contains(lowerBody, "failed_precondition") ||
		strings.Contains(lowerBody, "not available")
}

func isServiceReachable(serviceKey string, statusCode int, lowerBody string) bool {
	switch serviceKey {
	case "openai", "claude":
		return statusCode == http.StatusOK || statusCode == http.StatusUnauthorized
	case "gemini":
		return statusCode == http.StatusOK ||
			(statusCode == http.StatusBadRequest &&
				(strings.Contains(lowerBody, "api_key_invalid") || strings.Contains(lowerBody, "api key not valid")))
	case "grok", "openrouter", "groq":
		return statusCode == http.StatusOK || statusCode == http.StatusUnauthorized
	case "cursor", "copilot":
		return statusCode == http.StatusOK || statusCode == http.StatusNoContent ||
			statusCode == http.StatusUnauthorized || statusCode == http.StatusNotFound
	case "chatgpt", "claude-web", "perplexity":
		return statusCode == http.StatusOK || statusCode == http.StatusMovedPermanently ||
			statusCode == http.StatusFound || statusCode == http.StatusTemporaryRedirect ||
			statusCode == http.StatusPermanentRedirect
	case "github":
		return statusCode == http.StatusOK
	default:
		return statusCode == http.StatusOK || statusCode == http.StatusUnauthorized
	}
}

// CheckAI concurrently probes the selected AI and developer services either
// directly (when proxySpec is empty) or through the given proxy.
func (c *Client) CheckAI(ctx context.Context, proxySpec string, services []string) ([]AIResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(services) == 0 {
		services = DefaultAIServices
	}
	catalog := c.aiServices
	if len(catalog) == 0 {
		catalog = defaultAIServiceMap()
	}

	var hc *http.Client
	if strings.TrimSpace(proxySpec) != "" {
		proxyURL, err := parseProxyURL(proxySpec)
		if err != nil {
			return nil, err
		}
		tr := newProxyTransport(proxyURL)
		defer tr.CloseIdleConnections()
		hc = &http.Client{
			Transport: tr,
			Timeout:   c.timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		hc = &http.Client{
			Timeout: c.timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	results := make([]AIResult, len(services))
	var wg sync.WaitGroup
	for i, key := range services {
		svc, ok := catalog[key]
		if !ok {
			results[i] = AIResult{Key: key, Label: key, Status: "unknown_service", Detail: "Unknown service"}
			continue
		}
		wg.Add(1)
		go func(idx int, s AIService) {
			defer wg.Done()
			results[idx] = c.probeSingleAI(ctx, hc, s)
		}(i, svc)
	}
	wg.Wait()
	return results, nil
}

func (c *Client) probeSingleAI(ctx context.Context, hc *http.Client, svc AIService) AIResult {
	start := time.Now()
	res := AIResult{Key: svc.Key, Label: svc.Label}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, svc.URL, nil)
	if err != nil {
		res.Status = "error"
		res.Detail = err.Error()
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := hc.Do(req)
	if err != nil {
		res.Status = "error"
		res.Detail = err.Error()
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	defer func() { _ = resp.Body.Close() }()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	res.StatusCode = resp.StatusCode
	res.LatencyMs = time.Since(start).Milliseconds()
	res.OK, res.Status, res.Detail = EvaluateAIResponse(svc.Key, resp.StatusCode, resp.Header, string(raw))
	return res
}
