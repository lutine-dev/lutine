package scrub

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file finds secrets by what they look like, whatever the text around them is: tokens with a prefix
// of their vendor, webhook addresses, and strings that look random.

// A prefixedToken is a token that begins with a fixed text. Looking for that first is much faster than an
// expression for all of them.
type prefixedToken struct {
	prefixes []string
	re       *regexp.Regexp // matches the token at the start of a text
}

// maxTokenWindow is how much of the text behind a prefix the expression sees. The rest of a longer token
// is added after that.
const maxTokenWindow = 512

func prefixed(re string, prefixes ...string) prefixedToken {
	return prefixedToken{prefixes: prefixes, re: regexp.MustCompile(`^(?:` + re + `)`)}
}

// vendorTokens are the tokens of vendors that mark them with a prefix. The ones that have a rule of their
// own (AWS, GitHub, Vault, Slack and GCP keys) are not repeated here.
var vendorTokens = []prefixedToken{
	prefixed(`[sr]k_(?:live|test|prod)_[A-Za-z0-9]{10,}`, "sk_live_", "sk_test_", "sk_prod_", "rk_live_", "rk_test_", "rk_prod_"), // Stripe
	prefixed(`whsec_[A-Za-z0-9+/]{16,}={0,2}`, "whsec_"),                                                                          // Stripe
	prefixed(`SG\.[\w-]{16,}\.[\w-]{16,}`, "SG."),                                                                                 // SendGrid
	prefixed(`SK[0-9a-f]{32}`, "SK"),                                                                                              // Twilio
	prefixed(`key-[0-9a-f]{32}`, "key-"),                                                                                          // Mailgun
	prefixed(`xkeysib-[0-9a-f]{64}-\w{16}`, "xkeysib-"),                                                                           // Brevo
	prefixed(`npm_[A-Za-z0-9]{30,}`, "npm_"),                                                                                      // npm
	prefixed(`pypi-[\w-]{40,}`, "pypi-"),                                                                                          // PyPI
	prefixed(`rubygems_[0-9a-f]{48}`, "rubygems_"),                                                                                // RubyGems
	prefixed(`gl(?:pat|dt|rt|ptt|cbt|ft|soat|agent|imt|oas|ffct)-[\w.-]{20,}`, "glpat-", "gldt-", "glrt-", "glptt-", "glcbt-", "glft-", "glsoat-", "glagent-", "glimt-", "gloas-", "glffct-"), // GitLab
	prefixed(`gl(?:sa|c)_[\w+/=]{20,}`, "glsa_", "glc_"),                                      // Grafana
	prefixed(`shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}`, "shpat_", "shpca_", "shppa_", "shpss_"),    // Shopify
	prefixed(`do[opr]_v1_[0-9a-f]{64}`, "doo_v1_", "dop_v1_", "dor_v1_"),                      // DigitalOcean
	prefixed(`dapi[0-9a-f]{32}(?:-\d)?`, "dapi"),                                              // Databricks
	prefixed(`hf_[A-Za-z0-9]{30,}`, "hf_"),                                                    // Hugging Face
	prefixed(`sk-(?:(?:ant|proj|svcacct|admin|or)-[\w-]{20,}|[A-Za-z0-9]{32,})`, "sk-"),       // Anthropic, OpenAI
	prefixed(`nvapi-[\w-]{40,}`, "nvapi-"),                                                    // NVIDIA
	prefixed(`r8_[A-Za-z0-9]{37,}`, "r8_"),                                                    // Replicate
	prefixed(`GOCSPX-[\w-]{20,}|ya29\.[\w-]{20,}|1//0[\w-]{30,}`, "GOCSPX-", "ya29.", "1//0"), // Google OAuth
	prefixed(`xapp-\d-[\w-]{20,}|xoxe(?:\.xox[bp])?-[\w-]{20,}`, "xapp-", "xoxe"),             // Slack
	prefixed(`hv[br]\.[\w-]{24,}`, "hvb.", "hvr."),                                            // Vault batch and recovery tokens
	prefixed(`AGE-SECRET-KEY-1[0-9A-Z]{50,}`, "AGE-SECRET-KEY-1"),                             // age
	prefixed(`tskey-[\w-]{10,}`, "tskey-"),                                                    // Tailscale
	prefixed(`lin_(?:api|oauth)_\w{30,}|ntn_\w{30,}`, "lin_", "ntn_"),                         // Linear, Notion
	prefixed(`pscale_(?:tkn|pw|oauth)_[\w.=-]{30,}`, "pscale_"),                               // PlanetScale
	prefixed(`PMAK-[0-9a-f-]{50,}`, "PMAK-"),                                                  // Postman
	prefixed(`pul-[0-9a-f]{40}`, "pul-"),                                                      // Pulumi
	prefixed(`NR(?:AK|JS|II|IQ|RA|AA)-[\w-]{20,}`, "NR"),                                      // New Relic
	prefixed(`dt0[a-z]\d\d\.[A-Z0-9]{24}\.[A-Z0-9]{60,}`, "dt0"),                              // Dynatrace
	prefixed(`sntry[su]_[\w+/=-]{30,}`, "sntrys_", "sntryu_"),                                 // Sentry
	prefixed(`AT(?:ATT|CTT|BB)3?[\w=-]{28,}`, "ATATT", "ATCTT", "ATBB"),                       // Atlassian
	prefixed(`dp\.(?:pt|st|ct|sa|scim|audit)\.[\w.-]{20,}`, "dp."),                            // Doppler
	prefixed(`sk\.eyJ[\w-]{20,}\.[\w-]{20,}`, "sk.eyJ"),                                       // Mapbox
	prefixed(`sq0[a-z]{3}-[\w-]{20,}`, "sq0"),                                                 // Square
	prefixed(`da2-[a-z0-9]{26}`, "da2-"),                                                      // AWS AppSync
	prefixed(`sbp_[0-9a-f]{40}|sb_secret_[\w-]{20,}`, "sbp_", "sb_secret_"),                   // Supabase
	prefixed(`phx_[A-Za-z0-9]{30,}`, "phx_"),                                                  // PostHog
	prefixed(`v1\.0-[0-9a-f]{24}-[0-9a-f]{146}`, "v1.0-"),                                     // Cloudflare origin CA
}

// These tokens have their fixed text in the middle.
var (
	mailchimpRe = regexp.MustCompile(`\b[0-9a-f]{32}-us\d{1,2}`)
	hcpRe       = regexp.MustCompile(`\b[A-Za-z0-9]{14}\.atlasv1\.[\w=-]{40,}`)
	telegramRe  = regexp.MustCompile(`\b(?:bot)?\d{8,10}:AA[\w-]{33}`)
)

func findVendorTokens(input string) []rawReplacement {
	repls := findPrefixed(input, vendorTokens, true)
	for hint, re := range map[string]*regexp.Regexp{"-us": mailchimpRe, ".atlasv1.": hcpRe, ":AA": telegramRe} {
		if strings.Contains(input, hint) {
			for _, loc := range re.FindAllStringIndex(input, -1) {
				repls = append(repls, rawReplacement{start: loc[0], end: loc[1]})
			}
		}
	}
	return mergeReplacements(repls)
}

// findPrefixed finds tokens by their prefix. If they are words, no letter or digit stands before them.
func findPrefixed(input string, tokens []prefixedToken, areWords bool) []rawReplacement {
	var repls []rawReplacement
	for _, t := range tokens {
		for _, prefix := range t.prefixes {
			for pos := 0; ; {
				i := strings.Index(input[pos:], prefix)
				if i < 0 {
					break
				}
				start := pos + i
				pos = start + len(prefix)
				if areWords && start > 0 && isTokenByte(input[start-1]) && strings.IndexByte("+/-", input[start-1]) < 0 {
					continue
				}
				window := input[start:min(len(input), start+maxTokenWindow)]
				loc := t.re.FindStringIndex(window)
				if loc == nil {
					continue
				}
				if pos = start + loc[1]; loc[1] == maxTokenWindow {
					for pos < len(input) && isTokenByte(input[pos]) {
						pos++
					}
				}
				repls = append(repls, rawReplacement{start: start, end: pos})
			}
		}
	}
	return repls
}

var (
	// webhookRe captures the secret part of a webhook address.
	webhookRe = regexp.MustCompile(`(?i)\b(?:hooks\.slack\.com/(?:services|workflows|triggers)/|(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/|` +
		`[\w-]+\.webhook\.office\.com/webhookb2/|outlook\.office(?:365)?\.com/webhook/|events\.(?:eu\.)?pagerduty\.com/(?:integration|x-ere)/|` +
		`hooks\.zapier\.com/hooks/catch/|chat\.googleapis\.com/v1/spaces/[\w-]+/messages\?key=)([^\s"'<>\\?#]{8,}(?:\?[^\s"'<>\\#]*)?)`)
	// hookURLRe captures the path of other addresses that take events. A random part of it is a key.
	hookURLRe = regexp.MustCompile(`(?i)https?://(?:[\w.-]*hooks?\.[\w.:-]+/|[\w.:-]+/(?:[\w./-]*/)?(?:(?:web)?hooks?|integrations?)/)([\w./-]+)`)
	// signedQueryRe captures the value of a URL parameter that signs or opens the address.
	signedQueryRe = regexp.MustCompile(`(?i)(?:[?&]|&amp;|\\u0026)(sig|signature|x-(?:amz|goog)-(?:signature|security-token)|code|key|auth|apikey|hmac|hash)=([^&\s"'<>\\#]{8,})`)
	// urlUserRe captures the user of a URL without a password, which is where a token stands.
	urlUserRe = regexp.MustCompile(`\b[A-Za-z][A-Za-z0-9+.-]{1,20}://([^:@/\s"'<>\\\[\]]{12,})(?::[\w-]*)?@`)
	// userInfoRe captures the password in addresses without "://": the DSN of Go's MySQL driver, Oracle's
	// user/password@host, and a proxy.
	userInfoRe = regexp.MustCompile(`(?:^|[\s"'=,;(])[\w.$-]+:([^\s"'\\/:]+)@(?:tcp|unix|udp)?\(|(?:oracle:(?:thin|oci):|(?:sqlplus|sqlldr|expdp|impdp|rman|exp|imp)\s(?:[^\n|;&]*?\s)?["']?)[\w.$-]+/"?([^\s"'\\/]+)"?@|(?:^|[\s"'=,;(])[\w.$-]+:([^\s"'\\/:@]+)@[\w-]+(?:\.[\w-]+)+(?::\d+|[/\s"']|$)`)
	// publicBlockRe matches a PEM block that is no secret, such as a certificate or a public key.
	dkimRe        = regexp.MustCompile(`v=DKIM1[^"'\r\n]*`)
	publicBlockRe = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+)-----[^-]*(?:-----END [A-Z0-9 ]+-----|$)`)
	// passwordHashes are the hashes of crypt, htpasswd and LDAP, which can be cracked offline.
	passwordHashes = []prefixedToken{prefixed(`\$(?:1|2[abxy]?|5|6|7|y|gy|apr1|argon2(?:id|i|d)|scrypt|pbkdf2(?:-[\w-]+)?)\$[\w./$=,+-]{20,}|\{(?:SSHA|SHA|SMD5|MD5|CRYPT|SSHA256|SSHA512|PBKDF2[\w-]*)\}[\w./$=,+-]{16,}`,
		"$1$", "$2", "$5$", "$6$", "$7$", "$y$", "$gy$", "$apr1$", "$argon2", "$scrypt$", "$pbkdf2", "{SSHA", "{SHA", "{SMD5", "{MD5", "{CRYPT", "{PBKDF2")}
	// objectIDRe matches the IDs of roles and users in IAM, and of objects in Okta and Stripe.
	objectIDRe = regexp.MustCompile(`^(?:A[A-Z]{3}[A-Z0-9]{17}|(?:0oa|0ob|00o|00u|00g|aus|exk)[A-Za-z0-9]{17}|(?:price|prod|cus|acct|plan|sub|pi|evt|we|org|user|team|proj|txn)_[A-Za-z0-9]+)$`)
	// versionIDRe matches the names that the Serverless Framework gives the versions of functions.
	versionIDRe = regexp.MustCompile(`LambdaVersion[A-Za-z0-9]{40,}$`)
	// addressRe matches the start of an ARN up to the word behind it.
	addressRe = regexp.MustCompile(`arn:aws[^\s"'<>,]*$`)
	// urlBeforeRe matches the start of a URL up to a word in its path.
	urlBeforeRe = regexp.MustCompile(`[A-Za-z][\w+.-]*://[^\s"'<>?#=&]*$`)
	// documentURLRe matches the start of the address of a document, which has a random ID.
	documentURLRe = regexp.MustCompile(`://(?:docs|drive|sheets|slides)\.google\.$`)
	uuidRe        = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// nameBeforeRe captures the name in front of a value, which may be an option.
	nameBeforeRe = regexp.MustCompile("([A-Za-z_][\\w.-]*)(?:\\\\*[\"'`])?\\]?\\s*(?:=>|[:=])\\s*(?:!!?\\w+\\s+)?\\\\*[\"'`]?$|(?:^|\\s)--?([A-Za-z][\\w-]*)[ \\t]+\\\\*[\"'`]?$|\\b(\\w+[_-](?:secret|token|key|password))[ \\t]+[\"']?$")
	listBeforeRe = regexp.MustCompile("([A-Za-z_][\\w.-]*)(?:\\\\*[\"'`])?\\s*(?:=>|[:=])\\s*\\[[^\\[\\]{}]*$")
	hashBeforeRe = regexp.MustCompile(`(?i)(?:sha-?\d{1,3}|md5|vault:v\d+|ssh-(?:rsa|dss|ed25519)|ecdsa-[\w-]+)[ :=-]$`)
)

func findSecretURLParts(input string) []rawReplacement {
	if !strings.Contains(input, "/") {
		return nil
	}
	var repls []rawReplacement
	add := func(start, end int) {
		if !isPlaceholder(input[start:end]) && !markerRe.MatchString(input[start:end]) {
			repls = append(repls, rawReplacement{start: start, end: end})
		}
	}
	if lower := strings.ToLower(input); containsAny(lower, []string{"hook", "pagerduty", "chat.googleapis"}) {
		for _, loc := range webhookRe.FindAllStringSubmatchIndex(input, -1) {
			add(loc[2], loc[3])
		}
	}
	for _, loc := range hookURLRe.FindAllStringSubmatchIndex(input, -1) {
		for start := loc[2]; start < loc[3]; {
			end := loc[3]
			if i := strings.IndexByte(input[start:end], '/'); i >= 0 {
				end = start + i
			}
			if part := input[start:end]; uuidRe.MatchString(part) || looksRandom(part, true) || looksRandom(part[strings.LastIndexByte(part, '-')+1:], true) {
				add(start, end)
			}
			start = end + 1
		}
	}
	var queries [][]int
	if strings.ContainsAny(input, "?&") || strings.Contains(input, `\u0026`) {
		queries = signedQueryRe.FindAllStringSubmatchIndex(input, -1)
	}
	for _, loc := range queries {
		name, value := strings.ToLower(input[loc[2]:loc[3]]), input[loc[4]:loc[5]]
		signs := strings.HasPrefix(name, "sig") || strings.HasPrefix(name, "x-") || name == "apikey"
		if signs || looksRandom(strings.TrimRight(value, "="), true) || uuidRe.MatchString(value) && strings.Contains(input[max(0, loc[0]-maxPairLen):loc[0]], "webhook") {
			add(loc[4], loc[5])
		}
	}
	if !strings.Contains(input, "@") {
		return mergeReplacements(repls)
	}
	for _, loc := range urlUserRe.FindAllStringSubmatchIndex(input, -1) {
		if user := input[loc[2]:loc[3]]; looksRandom(user, true) {
			add(loc[2], loc[3])
		}
	}
	for _, loc := range userInfoRe.FindAllStringSubmatchIndex(input, -1) {
		for group := 2; group < len(loc); group += 2 {
			if loc[group] >= 0 && (group < 6 || looksLikePassword(input[loc[group]:loc[group+1]])) {
				add(loc[group], loc[group+1])
			}
		}
	}
	return mergeReplacements(repls)
}

// harmlessNames are the last words of names whose values may look random but open nothing.
var harmlessNames = map[string]struct{}{
	"id": {}, "ids": {}, "uid": {}, "uuid": {}, "guid": {}, "sid": {}, "kid": {}, "arn": {}, "arns": {},
	"hash": {}, "sha": {}, "sha1": {}, "sha256": {}, "sha384": {}, "sha512": {}, "sha256sum": {}, "md5": {},
	"etag": {}, "checksum": {}, "checksums": {}, "digest": {}, "integrity": {}, "fingerprint": {}, "fingerprints": {},
	"thumbprint": {}, "thumbprints": {}, "version": {}, "certificate": {}, "certificates": {}, "cert": {}, "certs": {},
	"crt": {}, "ca": {}, "cabundle": {}, "bundle": {}, "chain": {}, "csr": {}, "public": {}, "pubkey": {}, "principal": {},
	"principals": {}, "revision": {}, "commit": {}, "image": {}, "serial": {}, "audience": {}, "nameservers": {},
	"triggers": {}, "trigger": {}, "ciphertext": {}, "ami": {}, "verification": {},
}

// harmlessKeys are the words before "key" in the names of keys that open nothing.
var harmlessKeys = map[string]struct{}{
	"cache": {}, "partition": {}, "sort": {}, "hash": {}, "range": {}, "object": {}, "s3": {}, "foreign": {},
	"public": {}, "kms": {}, "idempotency": {}, "deduplication": {}, "group": {}, "tag": {}, "state": {}, "label": {},
	"map": {}, "ssh": {}, "host": {}, "bucket": {}, "publishable": {}, "site": {}, "answer": {}, "index": {}, "authorized": {},
}

// weakNames are the last words of names that may belong to a secret. The value decides.
var weakNames = map[string]struct{}{
	"key": {}, "auth": {}, "code": {}, "salt": {}, "seed": {}, "signature": {}, "sig": {}, "license": {}, "licence": {},
	"cookie": {}, "session": {}, "nonce": {}, "otp": {}, "login": {}, "webhook": {}, "encrypt": {}, "pepper": {}, "bearer": {},
	"pin": {}, "dsn": {}, "hmac": {}, "cipher": {}, "encryption": {}, "authentication": {},
}

// A nameHint says what the name of a value tells about it.
type nameHint int

const (
	saysNothing nameHint = iota
	saysHarmless
	saysMaybe
)

func hintOf(name string) nameHint {
	tokens := splitKeyTokens(name)
	n := len(tokens)
	if n == 0 {
		return saysNothing
	}
	last := tokens[n-1]
	if last == "key" || last == "keys" {
		if n >= 2 {
			if _, ok := harmlessKeys[tokens[n-2]]; ok {
				return saysHarmless
			}
		}
		return saysMaybe
	}
	if _, ok := harmlessNames[last]; ok {
		return saysHarmless
	}
	// source_code_hash_value, public_key_openssh, certificate_pem.
	if _, ok := secretValueSuffixes[last]; ok && n >= 2 {
		return hintOf(strings.Join(tokens[:n-1], "_"))
	}
	if _, ok := weakNames[last]; ok || isSecretKey(name) {
		return saysMaybe
	}
	return saysNothing
}

// findRandomTokens finds strings that look random. key is the name of the whole input, if it has one: a
// value called etag is no secret, and one called routing_key needs less to be one.
func findRandomTokens(input, key string) []rawReplacement {
	var repls []rawReplacement
	var public [][]int // the certificates and public keys
	searched := false
	for pos := 0; pos < len(input); {
		if !isTokenByte(input[pos]) {
			pos++
			continue
		}
		start := pos
		for pos < len(input) && isTokenByte(input[pos]) {
			pos++
		}
		if pos-start < minRandomLen {
			continue
		}
		end := pos
		for end < len(input) && input[end] == '=' && end < pos+2 {
			end++
		}
		parts := randomParts(input[start:pos], true, false)
		if len(parts) == 0 {
			continue
		}
		inURL := strings.Contains(input[start:pos], "/") && urlBeforeRe.MatchString(input[max(0, start-maxReferenceLen):start])
		if inURL {
			if parts = randomParts(input[start:pos], true, true); len(parts) == 0 {
				continue
			}
		}
		hint := hintBefore(input, start, end, key)
		if hint == saysNothing {
			parts = randomParts(input[start:pos], false, inURL)
		}
		if hint == saysHarmless || len(parts) == 0 || isHarmlessToken(input[start:pos]) {
			continue
		}
		if !searched {
			public, searched = publicBlocks(input), true
		}
		if inSpans(public, start) {
			continue
		}
		for _, part := range parts {
			part.start += start
			if part.end += start; part.end == pos {
				part.end = end
			}
			repls = append(repls, part)
		}
	}
	return repls
}

func isTokenByte(c byte) bool {
	return isASCIILetter(c) || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '_' || c == '-'
}

// hintBefore returns what the name of the token from start to end says about it.
func hintBefore(input string, start, end int, key string) nameHint {
	from := max(0, start-maxPairLen)
	before := input[from:start]
	if hashBeforeRe.MatchString(before) || addressRe.MatchString(before) || documentURLRe.MatchString(before) {
		return saysHarmless
	}
	if m := nameBeforeRe.FindStringSubmatch(before); m != nil {
		return hintOf(m[1] + m[2] + m[3])
	}
	if from = max(0, start-maxReferenceLen); strings.IndexByte(input[from:start], '[') >= 0 {
		if m := listBeforeRe.FindStringSubmatch(input[from:start]); m != nil {
			return hintOf(m[1])
		}
	}
	// In a longer text the name of the text says nothing about one word of it.
	if strings.TrimSpace(input) == input[start:end] {
		return hintOf(key)
	}
	return saysNothing
}

// isHarmlessToken reports whether a token that looks random is known to be no secret.
func isHarmlessToken(token string) bool {
	for _, prefix := range []string{"AAAAB3NzaC1", "AAAAC3NzaC1", "AAAAE2VjZHNh", "AAAAGnNrLXNza", "sha1-", "sha256-", "sha384-", "sha512-"} {
		if strings.HasPrefix(token, prefix) {
			return true
		}
	}
	if objectIDRe.MatchString(token) || versionIDRe.MatchString(token) {
		return true
	}
	// A public key or certificate, without the lines around it.
	if raw, ok := decodeBase64(token); ok && len(raw) > 40 && raw[0] == 0x30 && raw[1] >= 0x59 && !isPrivateKeyDER(raw) {
		return true
	}
	// Encoded text is no secret itself. What it says is checked by findEncodedSecrets.
	_, ok := decodeText(token)
	return ok
}

func publicBlocks(input string) [][]int {
	spans := dkimRe.FindAllStringIndex(input, -1)
	if !strings.Contains(input, "-----BEGIN ") {
		return spans
	}
	for _, loc := range publicBlockRe.FindAllStringSubmatchIndex(input, -1) {
		if !strings.Contains(input[loc[2]:loc[3]], "PRIVATE") {
			spans = append(spans, loc[:2])
		}
	}
	return spans
}

func inSpans(spans [][]int, pos int) bool {
	for _, s := range spans {
		if s[0] <= pos && pos < s[1] {
			return true
		}
	}
	return false
}

// decodeBase64 decodes s in the standard or the URL alphabet, with or without padding.
func decodeBase64(s string) ([]byte, bool) {
	s = strings.TrimRight(s, "=")
	enc := base64.RawStdEncoding
	if strings.ContainsAny(s, "-_") {
		enc = base64.RawURLEncoding
	}
	out, err := enc.DecodeString(s)
	return out, err == nil
}

// decodeText returns the text that s encodes in base64. It returns false if s encodes something else.
func decodeText(s string) (string, bool) {
	raw, ok := decodeBase64(s)
	if !ok || len(raw) < 6 || !isText(raw) {
		return "", false
	}
	return string(raw), true
}

func isText(raw []byte) bool {
	if !utf8.Valid(raw) {
		return false
	}
	for _, r := range string(raw) {
		if !unicode.IsPrint(r) && r != '\n' && r != '\r' && r != '\t' {
			return false
		}
	}
	return true
}
