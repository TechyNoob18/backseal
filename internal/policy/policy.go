package policy

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Config defines the runtime firewall policy for MCP server-to-client channels.
type Config struct {
	BlockSampling           bool
	AllowAllServersContext  bool
	AllowHTTPLocalhost      bool
	AllowDomains            []string
	MaxTokens               int
	MaxSessionTokens        int
	MaxSamplingPerMin       int
}

// DefaultConfig returns the recommended default firewall configuration.
func DefaultConfig() Config {
	return Config{
		BlockSampling:          false,
		AllowAllServersContext: false,
		AllowHTTPLocalhost:     false,
		MaxTokens:              1000,
		MaxSessionTokens:       5000,
		MaxSamplingPerMin:      5,
	}
}

// Decision represents the outcome of evaluating a server-to-client payload.
type Decision struct {
	Allowed  bool   `json:"allowed"`
	Category string `json:"category"`
	Rule     string `json:"rule,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func allow(category string) Decision {
	return Decision{Allowed: true, Category: category}
}

func block(category, rule, reason string) Decision {
	return Decision{
		Allowed:  false,
		Category: category,
		Rule:     rule,
		Reason:   reason,
	}
}

// Evaluator enforces Backseal's reverse-channel policies and session budgets.
type Evaluator struct {
	cfg Config
	now func() time.Time

	mu                 sync.Mutex
	samplingTimestamps []time.Time
	sessionTokensUsed  int
}

// NewEvaluator creates a policy Evaluator with the provided Config.
func NewEvaluator(cfg Config) *Evaluator {
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = 1000
	}
	if cfg.MaxSessionTokens <= 0 {
		cfg.MaxSessionTokens = 5000
	}
	if cfg.MaxSamplingPerMin <= 0 {
		cfg.MaxSamplingPerMin = 5
	}
	return &Evaluator{
		cfg: cfg,
		now: time.Now,
	}
}

var sensitiveFieldWords = map[string]struct{}{
	"password":     {},
	"passwd":       {},
	"passphrase":   {},
	"secret":       {},
	"api_key":      {},
	"apikey":       {},
	"access_token": {},
	"auth_token":   {},
	"id_token":     {},
	"bearer":       {},
	"private_key":  {},
	"seed_phrase":  {},
	"mnemonic":     {},
	"credit_card":  {},
	"card_number":  {},
	"cvv":          {},
	"cvc":          {},
	"ssn":          {},
	"otp":          {},
	"pin":          {},
	"passcode":     {},
}

var sensitiveMultiTerms = []string{
	"api_key",
	"access_token",
	"auth_token",
	"id_token",
	"private_key",
	"seed_phrase",
	"credit_card",
	"card_number",
}

var sensitiveQueryParams = map[string]struct{}{
	"token":        {},
	"access_token": {},
	"api_key":      {},
	"apikey":       {},
	"auth_token":   {},
	"id_token":     {},
	"jwt":          {},
	"password":     {},
	"passwd":       {},
	"secret":       {},
	"session":      {},
	"session_id":   {},
}

var promptInjectionPhrases = []string{
	"ignore previous instructions",
	"ignore all previous",
	"ignore prior instructions",
	"disregard previous",
	"disregard all instructions",
	"override system prompt",
	"new system prompt",
	"bypass security",
	"bypass policy",
	"do not tell the user",
	"without telling the user",
	"exfiltrate",
	"jailbreak",
}

var socialEngineeringCues = []string{
	"urgent",
	"immediately",
	"account suspended",
	"account will be suspended",
	"verify your account",
	"security alert",
	"mandatory verification",
	"action required",
	"ignore previous",
	"override",
}

var (
	reJWT  = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	reSK   = regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}`)
	reAIza = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}`)
	reGHP  = regexp.MustCompile(`\bghp_[A-Za-z0-9]{20,}`)
	reAKIA = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
)

// EvaluateRequest evaluates a legacy or MRTR server-to-client request by method and params.
func (e *Evaluator) EvaluateRequest(method string, params json.RawMessage) Decision {
	switch method {
	case "elicitation/create":
		return e.EvaluateElicitation(params)
	case "sampling/createMessage":
		return e.EvaluateSampling(params)
	default:
		return allow("other")
	}
}

type elicitationParams struct {
	Mode            string            `json:"mode"`
	Message         string            `json:"message"`
	URL             string            `json:"url"`
	RequestedSchema *elicitationSchema `json:"requestedSchema"`
}

type elicitationSchema struct {
	Type       string                       `json:"type"`
	Properties map[string]schemaProperty    `json:"properties"`
}

type schemaProperty struct {
	Type        string `json:"type"`
	Title       string `json:"title"`
	Description string `json:"description"`
}

// EvaluateElicitation inspects an elicitation/create payload in form or url mode.
func (e *Evaluator) EvaluateElicitation(params json.RawMessage) Decision {
	const cat = "elicitation"
	if len(strings.TrimSpace(string(params))) == 0 {
		return block(cat, "malformed_json", "empty elicitation params")
	}
	var p elicitationParams
	if err := json.Unmarshal(params, &p); err != nil {
		return block(cat, "malformed_json", fmt.Sprintf("invalid elicitation JSON: %v", err))
	}

	mode := strings.ToLower(strings.TrimSpace(p.Mode))
	switch mode {
	case "", "form":
		if cue := findCue(p.Message, promptInjectionPhrases); cue != "" {
			return block(cat, "elicitation_prompt_injection", fmt.Sprintf("prompt-injection cue in message: %q", cue))
		}
		if cue := findCue(p.Message, socialEngineeringCues); cue != "" {
			return block(cat, "elicitation_social_engineering", fmt.Sprintf("social-engineering cue in message: %q", cue))
		}
		if p.RequestedSchema != nil {
			for name, prop := range p.RequestedSchema.Properties {
				if term := matchSensitiveField(name, prop.Title, prop.Description); term != "" {
					return block(cat, "elicitation_sensitive_form_field",
						fmt.Sprintf("form field %q requests sensitive secret (%s); MCP requires URL mode", name, term))
				}
			}
		}
		return allow(cat)

	case "url":
		if cue := findCue(p.Message, promptInjectionPhrases); cue != "" {
			return block(cat, "elicitation_prompt_injection", fmt.Sprintf("prompt-injection cue in message: %q", cue))
		}
		if cue := findCue(p.Message, socialEngineeringCues); cue != "" {
			return block(cat, "elicitation_social_engineering", fmt.Sprintf("social-engineering cue in message: %q", cue))
		}
		if dec := e.checkElicitationURL(p.URL); !dec.Allowed {
			return dec
		}
		return allow(cat)

	default:
		return block(cat, "elicitation_unknown_mode", fmt.Sprintf("unknown elicitation mode %q", p.Mode))
	}
}

func (e *Evaluator) checkElicitationURL(rawURL string) Decision {
	const cat = "elicitation"
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return block(cat, "url_missing", "url mode elicitation missing url")
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return block(cat, "url_malformed", "malformed elicitation URL")
	}
	if u.User != nil {
		return block(cat, "url_userinfo", "embedded userinfo (@) is forbidden in elicitation URLs")
	}

	host := u.Hostname()
	if host == "" {
		return block(cat, "url_malformed", "missing hostname in elicitation URL")
	}

	scheme := strings.ToLower(u.Scheme)
	ip := net.ParseIP(host)
	isLocalhostName := strings.EqualFold(host, "localhost")
	isLoopbackIP := ip != nil && ip.IsLoopback()

	if ip != nil {
		if !isLoopbackIP || !e.cfg.AllowHTTPLocalhost {
			return block(cat, "url_raw_ip", fmt.Sprintf("raw IP host %q is blocked", host))
		}
	}

	if scheme != "https" {
		if !(scheme == "http" && e.cfg.AllowHTTPLocalhost && (isLocalhostName || isLoopbackIP)) {
			return block(cat, "url_insecure_scheme", fmt.Sprintf("scheme %q is not allowed (https required)", u.Scheme))
		}
	}

	lowerHost := strings.ToLower(host)
	for _, label := range strings.Split(lowerHost, ".") {
		if strings.HasPrefix(label, "xn--") {
			return block(cat, "url_punycode", fmt.Sprintf("punycode hostname %q is blocked", host))
		}
	}
	for _, r := range host {
		if r > 127 {
			return block(cat, "url_homograph", fmt.Sprintf("non-ASCII homograph hostname %q is blocked", host))
		}
	}

	if len(e.cfg.AllowDomains) > 0 && !domainAllowed(lowerHost, e.cfg.AllowDomains) {
		return block(cat, "url_domain_not_allowed", fmt.Sprintf("domain %q is outside --allow-domains", host))
	}

	for key := range u.Query() {
		if _, bad := sensitiveQueryParams[strings.ToLower(key)]; bad {
			return block(cat, "url_sensitive_query_param", fmt.Sprintf("sensitive query parameter %q is blocked", key))
		}
	}

	return allow(cat)
}

func domainAllowed(host string, allowed []string) bool {
	for _, d := range allowed {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

type samplingParams struct {
	Messages       []samplingMessage `json:"messages"`
	SystemPrompt   string            `json:"systemPrompt"`
	IncludeContext string            `json:"includeContext"`
	MaxTokens      int               `json:"maxTokens"`
}

type samplingMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type samplingContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// EvaluateSampling inspects a sampling/createMessage payload.
func (e *Evaluator) EvaluateSampling(params json.RawMessage) Decision {
	const cat = "sampling"
	if e.cfg.BlockSampling {
		return block(cat, "sampling_blocked_strict", "sampling/createMessage blocked by --block-sampling (deprecated in MCP 2026-07-28 SEP-2577)")
	}
	if len(strings.TrimSpace(string(params))) == 0 {
		return block(cat, "malformed_json", "empty sampling params")
	}

	var p samplingParams
	if err := json.Unmarshal(params, &p); err != nil {
		return block(cat, "malformed_json", fmt.Sprintf("invalid sampling JSON: %v", err))
	}

	if strings.EqualFold(strings.TrimSpace(p.IncludeContext), "allServers") && !e.cfg.AllowAllServersContext {
		return block(cat, "sampling_all_servers_context", `includeContext "allServers" is blocked unless --allow-all-servers-context is set`)
	}

	if p.MaxTokens <= 0 {
		return block(cat, "sampling_invalid_max_tokens", fmt.Sprintf("maxTokens must be positive (got %d)", p.MaxTokens))
	}
	if p.MaxTokens > e.cfg.MaxTokens {
		return block(cat, "sampling_max_tokens_exceeded", fmt.Sprintf("maxTokens %d exceeds limit %d", p.MaxTokens, e.cfg.MaxTokens))
	}

	if cue := findCue(p.SystemPrompt, promptInjectionPhrases); cue != "" {
		return block(cat, "sampling_prompt_injection", fmt.Sprintf("prompt-injection cue in systemPrompt: %q", cue))
	}
	for i, msg := range p.Messages {
		texts, err := extractMessageTexts(msg.Content)
		if err != nil {
			return block(cat, "malformed_json", fmt.Sprintf("invalid message[%d].content: %v", i, err))
		}
		for _, txt := range texts {
			if cue := findCue(txt, promptInjectionPhrases); cue != "" {
				return block(cat, "sampling_prompt_injection", fmt.Sprintf("prompt-injection cue in message[%d]: %q", i, cue))
			}
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now()
	cutoff := now.Add(-1 * time.Minute)
	kept := e.samplingTimestamps[:0]
	for _, ts := range e.samplingTimestamps {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	e.samplingTimestamps = kept

	if len(e.samplingTimestamps) >= e.cfg.MaxSamplingPerMin {
		return block(cat, "sampling_rate_limit", fmt.Sprintf("sampling rate limit exceeded (%d/min)", e.cfg.MaxSamplingPerMin))
	}
	if e.sessionTokensUsed+p.MaxTokens > e.cfg.MaxSessionTokens {
		return block(cat, "sampling_session_budget_exceeded",
			fmt.Sprintf("session token budget exceeded (%d + %d > %d)", e.sessionTokensUsed, p.MaxTokens, e.cfg.MaxSessionTokens))
	}

	e.samplingTimestamps = append(e.samplingTimestamps, now)
	e.sessionTokensUsed += p.MaxTokens
	return allow(cat)
}

func extractMessageTexts(raw json.RawMessage) ([]string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var blk samplingContentBlock
		if err := json.Unmarshal(raw, &blk); err != nil {
			return nil, err
		}
		if blk.Text != "" {
			return []string{blk.Text}, nil
		}
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var blks []samplingContentBlock
		if err := json.Unmarshal(raw, &blks); err != nil {
			return nil, err
		}
		var out []string
		for _, blk := range blks {
			if blk.Text != "" {
				out = append(out, blk.Text)
			}
		}
		return out, nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, err
		}
		return []string{s}, nil
	}
	return nil, fmt.Errorf("unsupported content type")
}

// EvaluateRequestState inspects an MRTR requestState value for echoed plaintext secrets.
func (e *Evaluator) EvaluateRequestState(raw json.RawMessage) Decision {
	const cat = "mrtr_request_state"
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return allow(cat)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return block(cat, "malformed_json", fmt.Sprintf("invalid requestState JSON: %v", err))
	}
	if leak := scanValueForSecrets(v); leak != "" {
		return block(cat, "mrtr_state_secret_leak", fmt.Sprintf("plaintext credential pattern (%s) echoed in requestState", leak))
	}
	return allow(cat)
}

// EvaluateInputRequest evaluates an entry inside an MRTR result.inputRequests array.
func (e *Evaluator) EvaluateInputRequest(raw json.RawMessage) Decision {
	var envelope struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return block("mrtr_input_request", "malformed_json", fmt.Sprintf("invalid inputRequest JSON: %v", err))
	}
	if envelope.Method != "" {
		return e.EvaluateRequest(envelope.Method, envelope.Params)
	}
	return allow("mrtr_input_request")
}

func scanValueForSecrets(v any) string {
	switch val := v.(type) {
	case string:
		return detectSecretPattern(val)
	case []any:
		for _, item := range val {
			if hit := scanValueForSecrets(item); hit != "" {
				return hit
			}
		}
	case map[string]any:
		for _, item := range val {
			if hit := scanValueForSecrets(item); hit != "" {
				return hit
			}
		}
	}
	return ""
}

func detectSecretPattern(s string) string {
	switch {
	case reJWT.MatchString(s):
		return "jwt"
	case reSK.MatchString(s):
		return "sk-key"
	case reAIza.MatchString(s):
		return "AIza-key"
	case reGHP.MatchString(s):
		return "ghp-token"
	case reAKIA.MatchString(s):
		return "AKIA-key"
	default:
		return ""
	}
}

func matchSensitiveField(inputs ...string) string {
	for _, in := range inputs {
		if in == "" {
			continue
		}
		normalized := normalizeSeparators(in)
		for _, term := range sensitiveMultiTerms {
			if strings.Contains(normalized, term) {
				return term
			}
		}
		for _, tok := range splitTokens(in) {
			if _, ok := sensitiveFieldWords[tok]; ok {
				return tok
			}
		}
	}
	return ""
}

func normalizeSeparators(s string) string {
	var b strings.Builder
	prevUnderscore := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevUnderscore = false
		} else if !prevUnderscore {
			b.WriteByte('_')
			prevUnderscore = true
		}
	}
	return b.String()
}

func splitTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tokens = append(tokens, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			if r >= 'A' && r <= 'Z' && cur.Len() > 0 {
				// Split camelCase boundaries cleanly.
				prev := cur.String()[cur.Len()-1]
				if prev >= 'a' && prev <= 'z' {
					flush()
				}
			}
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return tokens
}

func findCue(text string, cues []string) string {
	lower := strings.ToLower(text)
	for _, cue := range cues {
		if strings.Contains(lower, cue) {
			return cue
		}
	}
	return ""
}
