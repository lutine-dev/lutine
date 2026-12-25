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

var pemPrivateKeyRe = regexp.MustCompile(`(?s)^-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?|OpenVPN Static key V1)-----.*?(?:-----END (?:[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?|OpenVPN Static key V1)-----|\z)`)

func findPEMPrivateKeys(input string) []rawReplacement {
	if !strings.Contains(input, "-----BEGIN ") {
		return nil
	}
	var repls []rawReplacement
	for pos := 0; pos < len(input); {
		rel := strings.Index(input[pos:], "-----BEGIN ")
		if rel < 0 {
			break
		}
		start := pos + rel
		if loc := pemPrivateKeyRe.FindStringIndex(input[start:]); loc != nil {
			end := start + loc[1]
			repls = append(repls, rawReplacement{start: start, end: end})
			pos = end
		} else {
			pos = start + len("-----BEGIN ")
		}
	}
	return repls
}

func findAWSAccessKeys(input string) []rawReplacement {
	var repls []rawReplacement
	n := len(input)
	for _, prefix := range []string{"AKIA", "ASIA"} {
		for pos := 0; pos+20 <= n; {
			rel := strings.Index(input[pos:], prefix)
			if rel < 0 {
				break
			}
			start := pos + rel
			pos = start + 4
			if start+20 > n {
				break
			}
			if start > 0 && wordIdentTable[input[start-1]] {
				continue
			}
			if start+20 < n && wordIdentTable[input[start+20]] {
				continue
			}
			ok := true
			for i := start + 4; i < start+20; i++ {
				c := input[i]
				if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')) {
					ok = false
					break
				}
			}
			if ok {
				repls = append(repls, rawReplacement{start: start, end: start + 20})
				pos = start + 20
			}
		}
	}
	return mergeReplacements(repls)
}

func findGitHubTokens(input string) []rawReplacement {
	var repls []rawReplacement
	n := len(input)
	for _, spec := range []struct {
		prefix string
		minLen int
	}{
		{"ghp_", 40}, {"gho_", 40}, {"ghu_", 40}, {"ghs_", 40}, {"ghr_", 40}, {"github_pat_", 33},
	} {
		for pos := 0; pos+spec.minLen <= n; {
			rel := strings.Index(input[pos:], spec.prefix)
			if rel < 0 {
				break
			}
			start := pos + rel
			pos = start + len(spec.prefix)
			if start > 0 && wordIdentTable[input[start-1]] {
				continue
			}
			end := pos
			for end < n && wordIdentTable[input[end]] {
				end++
			}
			if end-start >= spec.minLen {
				repls = append(repls, rawReplacement{start: start, end: end})
				pos = end
			}
		}
	}
	return mergeReplacements(repls)
}

func findVaultTokens(input string) []rawReplacement {
	var repls []rawReplacement
	n := len(input)
	for pos := 0; pos+26 <= n; {
		rel := strings.Index(input[pos:], "s.")
		if rel < 0 {
			break
		}
		idx := pos + rel
		pos = idx + 2
		// Either hvs.[A-Za-z0-9_-]{24,} or s.[A-Za-z0-9]{24,}
		if idx >= 2 && input[idx-2] == 'h' && input[idx-1] == 'v' {
			start := idx - 2
			if start > 0 && wordIdentTable[input[start-1]] {
				continue
			}
			end := idx + 2
			for end < n && fieldKeyByteTable[input[end]] {
				end++
			}
			if end-(idx+2) >= 24 && (end == n || !wordIdentTable[input[end]]) {
				// Ensure the last char matched is \w (for \b at end): wait, regexp \b after [A-Za-z0-9_-]{24,}
				// requires boundary between last char and next char. If last char is '-', \b matches before \w!
				// Check exact match via small window if ending in '-'.
				if input[end-1] != '-' {
					repls = append(repls, rawReplacement{start: start, end: end})
					pos = end
					continue
				}
				for end > idx+2+24 && input[end-1] == '-' && (end == n || !wordIdentTable[input[end]]) {
					end--
				}
				if end-(idx+2) >= 24 {
					lastIsW := wordIdentTable[input[end-1]]
					nextIsW := end < n && wordIdentTable[input[end]]
					if lastIsW != nextIsW {
						repls = append(repls, rawReplacement{start: start, end: end})
						pos = end
					}
				}
			}
			continue
		}
		if idx > 0 && wordIdentTable[input[idx-1]] {
			continue
		}
		end := idx + 2
		for end < n {
			c := input[end]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
				break
			}
			end++
		}
		if end-(idx+2) >= 24 && (end == n || !wordIdentTable[input[end]]) {
			repls = append(repls, rawReplacement{start: idx, end: end})
			pos = end
		}
	}
	return repls
}

func findGCPAPIKeys(input string) []rawReplacement {
	var repls []rawReplacement
	n := len(input)
	for pos := 0; pos+39 <= n; {
		rel := strings.Index(input[pos:], "AIza")
		if rel < 0 {
			break
		}
		start := pos + rel
		pos = start + 4
		if start+39 > n {
			break
		}
		if start > 0 && wordIdentTable[input[start-1]] {
			continue
		}
		ok := true
		for i := start + 4; i < start+39; i++ {
			if !fieldKeyByteTable[input[i]] {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		lastIsW := wordIdentTable[input[start+38]]
		nextIsW := start+39 < n && wordIdentTable[input[start+39]]
		if lastIsW != nextIsW {
			repls = append(repls, rawReplacement{start: start, end: start + 39})
			pos = start + 39
		}
	}
	return repls
}

func findSlackTokens(input string) []rawReplacement {
	var repls []rawReplacement
	n := len(input)
	for pos := 0; pos+15 <= n; {
		rel := strings.Index(input[pos:], "xox")
		if rel < 0 {
			break
		}
		start := pos + rel
		pos = start + 3
		if start+15 > n || start > 0 && wordIdentTable[input[start-1]] {
			continue
		}
		t := input[start+3]
		if (t != 'b' && t != 'a' && t != 'p' && t != 'r' && t != 's') || input[start+4] != '-' {
			continue
		}
		end := start + 5
		for end < n {
			c := input[end]
			if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-') {
				break
			}
			end++
		}
		if end-(start+5) >= 10 {
			for end > start+15 {
				lastIsW := wordIdentTable[input[end-1]]
				nextIsW := end < n && wordIdentTable[input[end]]
				if lastIsW != nextIsW {
					break
				}
				end--
			}
			lastIsW := wordIdentTable[input[end-1]]
			nextIsW := end < n && wordIdentTable[input[end]]
			if end-(start+5) >= 10 && lastIsW != nextIsW {
				repls = append(repls, rawReplacement{start: start, end: end})
				pos = end
			}
		}
	}
	return repls
}

func findJWTTokens(input string) []rawReplacement {
	var repls []rawReplacement
	n := len(input)
	for pos := 0; pos+38 <= n; {
		rel := strings.Index(input[pos:], "eyJ")
		if rel < 0 {
			break
		}
		start := pos + rel
		pos = start + 3
		if start > 0 && wordIdentTable[input[start-1]] {
			continue
		}
		p := start + 3
		for p < n && fieldKeyByteTable[input[p]] {
			p++
		}
		if p-(start+3) < 10 || p+14 >= n || input[p] != '.' || input[p+1] != 'e' || input[p+2] != 'y' || input[p+3] != 'J' {
			continue
		}
		q := p + 4
		for q < n && fieldKeyByteTable[input[q]] {
			q++
		}
		if q-(p+4) < 10 || q+11 > n || input[q] != '.' {
			continue
		}
		r := q + 1
		for r < n && fieldKeyByteTable[input[r]] {
			r++
		}
		if r-(q+1) >= 10 {
			for r > q+11 {
				lastIsW := wordIdentTable[input[r-1]]
				nextIsW := r < n && wordIdentTable[input[r]]
				if lastIsW != nextIsW {
					break
				}
				r--
			}
			lastIsW := wordIdentTable[input[r-1]]
			nextIsW := r < n && wordIdentTable[input[r]]
			if r-(q+1) >= 10 && lastIsW != nextIsW {
				repls = append(repls, rawReplacement{start: start, end: r})
				pos = r
			}
		}
	}
	return repls
}

type vendorPrefixEntry struct {
	prefix string
	re     *regexp.Regexp
}

var (
	vendorPairBits [1024]uint64
	vendorByPair   map[uint16][]vendorPrefixEntry
)

func init() {
	vendorByPair = make(map[uint16][]vendorPrefixEntry, 64)
	for _, t := range vendorTokens {
		for _, prefix := range t.prefixes {
			pair := uint16(prefix[0])<<8 | uint16(prefix[1])
			vendorPairBits[pair>>6] |= 1 << (pair & 63)
			vendorByPair[pair] = append(vendorByPair[pair], vendorPrefixEntry{prefix: prefix, re: t.re})
		}
	}
}

func findVendorTokens(input string) []rawReplacement {
	var repls []rawReplacement
	n := len(input)
	// Single-pass 2-byte bitmap scan across all vendor token prefixes (replaces 59 separate full-text scans).
	if n >= 2 {
		for pos := 0; pos < n-1; {
			pair := uint16(input[pos])<<8 | uint16(input[pos+1])
			if vendorPairBits[pair>>6]&(1<<(pair&63)) == 0 {
				pos++
				continue
			}
			if pos > 0 && tokenByteTable[input[pos-1]] && input[pos-1] != '+' && input[pos-1] != '/' && input[pos-1] != '-' {
				pos++
				continue
			}
			matchedEnd := 0
			for _, entry := range vendorByPair[pair] {
				if !strings.HasPrefix(input[pos:], entry.prefix) {
					continue
				}
				window := input[pos:min(n, pos+maxTokenWindow)]
				loc := entry.re.FindStringIndex(window)
				if loc == nil {
					continue
				}
				end := pos + loc[1]
				if loc[1] == maxTokenWindow {
					for end < n && tokenByteTable[input[end]] {
						end++
					}
				}
				repls = append(repls, rawReplacement{start: pos, end: end})
				if end > matchedEnd {
					matchedEnd = end
				}
			}
			if matchedEnd > pos {
				pos = matchedEnd
			} else {
				pos++
			}
		}
	}
	if strings.Contains(input, "-us") {
		for _, loc := range mailchimpRe.FindAllStringIndex(input, -1) {
			repls = append(repls, rawReplacement{start: loc[0], end: loc[1]})
		}
	}
	if strings.Contains(input, ".atlasv1.") {
		for _, loc := range hcpRe.FindAllStringIndex(input, -1) {
			repls = append(repls, rawReplacement{start: loc[0], end: loc[1]})
		}
	}
	if strings.Contains(input, ":AA") {
		for _, loc := range telegramRe.FindAllStringIndex(input, -1) {
			repls = append(repls, rawReplacement{start: loc[0], end: loc[1]})
		}
	}
	return mergeReplacements(repls)
}

var (
	// webhookRe captures the secret part of a webhook address.
	webhookRe = regexp.MustCompile(`(?i)\b(?:hooks\.slack\.com/(?:services|workflows|triggers)/|(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/|` +
		`[\w-]+\.webhook\.office\.com/webhookb2/|outlook\.office(?:365)?\.com/webhook/|events\.(?:eu\.)?pagerduty\.com/(?:integration|x-ere)/|` +
		`hooks\.zapier\.com/hooks/catch/|chat\.googleapis\.com/v1/spaces/[\w-]+/messages\?key=)([^\s"'<>\\?#]{8,}(?:\?[^\s"'<>\\#]*)?)`)
	// hookURLRe captures the path of other addresses that take events. A random part of it is a key.
	hookURLRe = regexp.MustCompile(`(?i)https?://(?:[\w.-]*hooks?\.[\w.:-]+/|[\w.:-]+/(?:[\w./-]*/)?(?:(?:web)?hooks?|integrations?)/)([\w./-]+)`)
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
	// documentURLRe matches the start of the address of a document, which has a random ID.
	documentURLRe = regexp.MustCompile(`://(?:docs|drive|sheets|slides)\.google\.$`)
	uuidRe        = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hashBeforeRe  = regexp.MustCompile(`(?i)(?:sha-?\d{1,3}|md5|vault:v\d+|ssh-(?:rsa|dss|ed25519)|ecdsa-[\w-]+)[ :=-]$`)
)

func findPasswordHashes(input string) []rawReplacement {
	if !strings.ContainsAny(input, "${") {
		return nil
	}
	re := passwordHashes[0].re
	var repls []rawReplacement
	for pos := 0; pos < len(input); {
		c := input[pos]
		if c != '$' && c != '{' {
			// Jump to next '$' or '{' using SIMD IndexByte when possible.
			d := strings.IndexByte(input[pos:], '$')
			b := strings.IndexByte(input[pos:], '{')
			if d < 0 && b < 0 {
				break
			}
			if d < 0 {
				pos += b
			} else if b < 0 || d < b {
				pos += d
			} else {
				pos += b
			}
			c = input[pos]
		}
		start := pos
		pos++
		// Quick prefix filter matching passwordHashes prefixes.
		rest := input[start:]
		matched := false
		if c == '$' && len(rest) >= 3 {
			switch rest[1] {
			case '1', '5', '6', '7', 'y':
				matched = rest[2] == '$'
			case '2':
				matched = true
			case 'g':
				matched = len(rest) >= 4 && rest[2] == 'y' && rest[3] == '$'
			case 'a':
				matched = strings.HasPrefix(rest, "$apr1$") || strings.HasPrefix(rest, "$argon2")
			case 's':
				matched = strings.HasPrefix(rest, "$scrypt$")
			case 'p':
				matched = strings.HasPrefix(rest, "$pbkdf2")
			}
		} else if c == '{' && len(rest) >= 5 {
			switch rest[1] {
			case 'S':
				matched = strings.HasPrefix(rest, "{SSHA") || strings.HasPrefix(rest, "{SHA") || strings.HasPrefix(rest, "{SMD5")
			case 'M':
				matched = strings.HasPrefix(rest, "{MD5")
			case 'C':
				matched = strings.HasPrefix(rest, "{CRYPT")
			case 'P':
				matched = strings.HasPrefix(rest, "{PBKDF2")
			}
		}
		if !matched {
			continue
		}
		window := input[start:min(len(input), start+maxTokenWindow)]
		loc := re.FindStringIndex(window)
		if loc == nil {
			continue
		}
		end := start + loc[1]
		if loc[1] == maxTokenWindow {
			for end < len(input) && tokenByteTable[input[end]] {
				end++
			}
		}
		repls = append(repls, rawReplacement{start: start, end: end})
		pos = end
	}
	return mergeReplacements(repls)
}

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
	hasHook := containsFoldASCII(input, "hook")
	if hasHook || containsFoldASCII(input, "pagerduty") || containsFoldASCII(input, "chat.googleapis") {
		for _, loc := range webhookRe.FindAllStringSubmatchIndex(input, -1) {
			add(loc[2], loc[3])
		}
	}
	hasScheme := strings.Contains(input, "://")
	if hasScheme && (hasHook || containsFoldASCII(input, "integration")) {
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
	}
	if strings.ContainsAny(input, "?&") || containsFoldASCII(input, `\u0026`) {
		scanSignedQueries(input, add)
	}
	if !strings.Contains(input, "@") {
		return mergeReplacements(repls)
	}
	if hasScheme {
		for pos := 0; pos < len(input); {
			rel := strings.Index(input[pos:], "://")
			if rel < 0 {
				break
			}
			sep := pos + rel
			after := sep + 3
			// Quick scan: look for '@' before whitespace, quote, '/', '<', '>', '\', '[', ']'.
			atPos := -1
			tokEnd := after
			for tokEnd < len(input) {
				c := input[tokEnd]
				if c == '@' {
					atPos = tokEnd
					break
				}
				if spaceByteTable[c] || c == '/' || c == '"' || c == '\'' || c == '<' || c == '>' || c == '\\' || c == '[' || c == ']' {
					break
				}
				tokEnd++
			}
			if atPos < 0 || atPos-after < 12 {
				pos = after
				continue
			}
			// Walk back across valid scheme [A-Za-z0-9+.-] (max 21 chars + 1 for \b check).
			winStart := max(0, sep-22)
			if loc := urlUserRe.FindStringSubmatchIndex(input[winStart : atPos+1]); loc != nil {
				uStart, uEnd := winStart+loc[2], winStart+loc[3]
				if looksRandom(input[uStart:uEnd], true) {
					add(uStart, uEnd)
				}
			}
			pos = atPos + 1
		}
	}
	// @-driven scan for userInfoRe: only run userInfoRe on lines that have ':' or '/' in the token before '@'.
	lastLineEnd := -1
	for pos := 0; pos < len(input); {
		rel := strings.IndexByte(input[pos:], '@')
		if rel < 0 {
			break
		}
		at := pos + rel
		pos = at + 1
		if at < lastLineEnd {
			continue
		}
		// Walk backwards from '@' stopping at whitespace, quotes, or '\'.
		hasSep := false
		for p := at - 1; p >= 0; p-- {
			c := input[p]
			if c == ':' || c == '/' {
				hasSep = true
				break
			}
			if spaceByteTable[c] || c == '\'' || c == '\\' {
				break
			}
			if c == '"' && (p == 0 || input[p-1] != '/') && p != at-1 {
				break
			}
		}
		if !hasSep {
			continue
		}
		lineStart := strings.LastIndexByte(input[:at], '\n') + 1
		lineEnd := len(input)
		if nl := strings.IndexByte(input[at:], '\n'); nl >= 0 {
			lineEnd = at + nl
		}
		lastLineEnd = lineEnd
		for _, loc := range userInfoRe.FindAllStringSubmatchIndex(input[lineStart:lineEnd], -1) {
			for group := 2; group < len(loc); group += 2 {
				if loc[group] >= 0 {
					s, e := lineStart+loc[group], lineStart+loc[group+1]
					if group < 6 || looksLikePassword(input[s:e]) {
						add(s, e)
					}
				}
			}
		}
	}
	return mergeReplacements(repls)
}

func scanSignedQueries(input string, add func(start, end int)) {
	n := len(input)
	for i := 0; i < n; {
		c := input[i]
		nameStart := -1
		if c == '?' {
			nameStart = i + 1
		} else if c == '&' {
			if hasPrefixFoldASCII(input[i+1:], "amp;") {
				nameStart = i + 5
			} else {
				nameStart = i + 1
			}
		} else if c == '\\' && hasPrefixFoldASCII(input[i:], `\u0026`) {
			nameStart = i + 6
		} else {
			i++
			continue
		}
		if nameStart >= n {
			break
		}
		rest := input[nameStart:]
		var nameLen int
		switch asciiLowerTable[rest[0]] {
		case 's':
			if hasPrefixFoldASCII(rest, "signature=") {
				nameLen = 9
			} else if hasPrefixFoldASCII(rest, "sig=") {
				nameLen = 3
			}
		case 'x':
			if hasPrefixFoldASCII(rest, "x-amz-signature=") {
				nameLen = 15
			} else if hasPrefixFoldASCII(rest, "x-amz-security-token=") {
				nameLen = 20
			} else if hasPrefixFoldASCII(rest, "x-goog-signature=") {
				nameLen = 16
			} else if hasPrefixFoldASCII(rest, "x-goog-security-token=") {
				nameLen = 21
			}
		case 'c':
			if hasPrefixFoldASCII(rest, "code=") {
				nameLen = 4
			}
		case 'k':
			if hasPrefixFoldASCII(rest, "key=") {
				nameLen = 3
			}
		case 'a':
			if hasPrefixFoldASCII(rest, "apikey=") {
				nameLen = 6
			} else if hasPrefixFoldASCII(rest, "auth=") {
				nameLen = 4
			}
		case 'h':
			if hasPrefixFoldASCII(rest, "hmac=") {
				nameLen = 4
			} else if hasPrefixFoldASCII(rest, "hash=") {
				nameLen = 4
			}
		}
		if nameLen == 0 {
			i++
			continue
		}
		vStart := nameStart + nameLen + 1 // skip '='
		vEnd := vStart
		for vEnd < n {
			vc := input[vEnd]
			if vc == '&' || spaceByteTable[vc] || vc == '"' || vc == '\'' || vc == '<' || vc == '>' || vc == '\\' || vc == '#' {
				break
			}
			vEnd++
		}
		if vEnd-vStart >= 8 {
			name := input[nameStart : nameStart+nameLen]
			value := input[vStart:vEnd]
			signs := hasPrefixFoldASCII(name, "sig") || hasPrefixFoldASCII(name, "x-") || equalFoldASCII(name, "apikey")
			if signs || looksRandom(strings.TrimRight(value, "="), true) || uuidRe.MatchString(value) && strings.Contains(input[max(0, i-maxPairLen):i], "webhook") {
				add(vStart, vEnd)
			}
			i = vEnd
			continue
		}
		i++
	}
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
	var kt keyTokens
	kt.parse(name)
	return hintOfTokens(&kt, kt.n)
}

func hintOfTokens(kt *keyTokens, n int) nameHint {
	if n == 0 {
		return saysNothing
	}
	lastIdx := n - 1
	if kt.equal(lastIdx, "key") || kt.equal(lastIdx, "keys") {
		if n >= 2 && kt.in(harmlessKeys, n-2) {
			return saysHarmless
		}
		return saysMaybe
	}
	if kt.in(harmlessNames, lastIdx) {
		return saysHarmless
	}
	// source_code_hash_value, public_key_openssh, certificate_pem.
	if kt.in(secretValueSuffixes, lastIdx) && n >= 2 {
		return hintOfTokens(kt, n-1)
	}
	if kt.in(weakNames, lastIdx) {
		return saysMaybe
	}
	// Check isSecretKey on the prefix tokens[0:n].
	saved := kt.n
	kt.n = n
	secret := isSecretKeyTokens(kt)
	kt.n = saved
	if secret {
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
		if !tokenByteTable[input[pos]] {
			pos++
			continue
		}
		start := pos
		for pos < len(input) && tokenByteTable[input[pos]] {
			pos++
		}
		if pos-start < minRandomLen {
			continue
		}
		end := pos
		for end < len(input) && input[end] == '=' && end < pos+2 {
			end++
		}
		tok := input[start:pos]
		if hasHarmlessTokenPrefix(tok) {
			continue
		}
		parts := randomParts(tok, true, false)
		if len(parts) == 0 {
			continue
		}
		inURL := strings.IndexByte(tok, '/') >= 0 && hasURLBefore(input, start)
		if inURL {
			if parts = randomParts(tok, true, true); len(parts) == 0 {
				continue
			}
		}
		hint := hintBefore(input, start, end, key)
		if hint == saysNothing {
			parts = randomParts(tok, false, inURL)
		}
		if hint == saysHarmless || len(parts) == 0 || isHarmlessToken(tok) {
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
	return tokenByteTable[c]
}

// hasURLBefore matches urlBeforeRe (`[A-Za-z][\w+.-]*://[^\s"'<>?#=&]*$`) ending at start.
func hasURLBefore(input string, start int) bool {
	from := max(0, start-maxReferenceLen)
	p := start
	for p > from {
		c := input[p-1]
		if spaceByteTable[c] || c == '"' || c == '\'' || c == '<' || c == '>' || c == '?' || c == '#' || c == '=' || c == '&' {
			break
		}
		p--
	}
	idx := strings.Index(input[p:start], "://")
	if idx <= 0 {
		return false
	}
	scheme := input[p : p+idx]
	// Need at least one [A-Za-z] followed by [\w+.-]* ending at scheme end.
	for i := len(scheme) - 1; i >= 0; i-- {
		c := scheme[i]
		if isASCIILetter(c) {
			return true
		}
		if !wordIdentTable[c] && c != '+' && c != '.' && c != '-' {
			return false
		}
	}
	return false
}

// hasARNBefore matches addressRe (`arn:aws[^\s"'<>,]*$`) ending at start.
func hasARNBefore(input string, start int) bool {
	from := max(0, start-maxPairLen)
	p := start
	for p > from {
		c := input[p-1]
		if spaceByteTable[c] || c == '"' || c == '\'' || c == '<' || c == '>' || c == ',' {
			break
		}
		p--
	}
	return strings.Contains(input[p:start], "arn:aws")
}

// matchNameBefore matches nameBeforeRe anchored at the end of before.
func matchNameBefore(before string) string {
	n := len(before)
	if n == 0 {
		return ""
	}
	p := n
	hadBacktick := false
	if before[p-1] == '"' || before[p-1] == '\'' || before[p-1] == '`' {
		hadBacktick = before[p-1] == '`'
		p--
	}
	bsStart := p
	for p > 0 && before[p-1] == '\\' {
		p--
	}
	hadBackslashes := p < bsStart
	afterQuote := p

	// Branch 1: ([A-Za-z_][\w.-]*)(?:\\*["'`])?\]?\s*(?:=>|[:=])\s*(?:!!?\w+\s+)?\\*["'`]?$
	{
		q := afterQuote
		for q > 0 && spaceByteTable[before[q-1]] {
			q--
		}
		// Optional YAML tag: (?:!!?\w+\s+)?
		// Only valid if there was trailing whitespace between the tag and afterQuote.
		if q < afterQuote && q > 1 && wordIdentTable[before[q-1]] {
			t := q
			for t > 0 && wordIdentTable[before[t-1]] {
				t--
			}
			if t > 0 && before[t-1] == '!' {
				t--
				if t > 0 && before[t-1] == '!' {
					t--
				}
				// Check if preceded by \s*(?:=>|[:=])
				u := t
				for u > 0 && spaceByteTable[before[u-1]] {
					u--
				}
				if u > 0 && (before[u-1] == ':' || before[u-1] == '=' || (before[u-1] == '>' && u >= 2 && before[u-2] == '=')) {
					q = u
				}
			}
		}
		matchedSep := false
		if q > 0 {
			if before[q-1] == '>' && q >= 2 && before[q-2] == '=' {
				q -= 2
				matchedSep = true
			} else if before[q-1] == ':' || before[q-1] == '=' {
				q--
				matchedSep = true
			}
		}
		if matchedSep {
			for q > 0 && spaceByteTable[before[q-1]] {
				q--
			}
			if q > 0 && before[q-1] == ']' {
				q--
			}
			if q > 0 && (before[q-1] == '"' || before[q-1] == '\'' || before[q-1] == '`') {
				q--
				for q > 0 && before[q-1] == '\\' {
					q--
				}
			}
			end := q
			s := end
			for s > 0 && identByteTable[before[s-1]] {
				s--
			}
			for s < end && !isASCIILetter(before[s]) && before[s] != '_' {
				s++
			}
			if s < end {
				return before[s:end]
			}
		}
	}

	// Branch 2: (?:^|\s)--?([A-Za-z][\w-]*)[ \t]+\\*["'`]?$
	{
		q := afterQuote
		for q > 0 && (before[q-1] == ' ' || before[q-1] == '\t') {
			q--
		}
		if q < afterQuote && q > 0 {
			end := q
			s := end
			for s > 0 && fieldKeyByteTable[before[s-1]] {
				s--
			}
			// Check for leading - or -- right after start or whitespace.
			if s < end && before[s] == '-' && (s == 0 || spaceByteTable[before[s-1]]) {
				ns := s + 1
				if ns < end && before[ns] == '-' {
					ns++
				}
				if ns < end && isASCIILetter(before[ns]) {
					return before[ns:end]
				}
			}
		}
	}

	// Branch 3: \b(\w+[_-](?:secret|token|key|password))[ \t]+["']?$
	if !hadBacktick && !hadBackslashes {
		q := afterQuote
		for q > 0 && (before[q-1] == ' ' || before[q-1] == '\t') {
			q--
		}
		if q < afterQuote && q >= 5 {
			var sufLen int
			switch before[q-1] {
			case 't':
				if q >= 7 && before[q-6:q] == "secret" {
					sufLen = 6
				}
			case 'n':
				if q >= 6 && before[q-5:q] == "token" {
					sufLen = 5
				}
			case 'y':
				if q >= 4 && before[q-3:q] == "key" {
					sufLen = 3
				}
			case 'd':
				if q >= 9 && before[q-8:q] == "password" {
					sufLen = 8
				}
			}
			if sufLen > 0 {
				sepIdx := q - sufLen - 1
				if sepIdx > 0 && (before[sepIdx] == '_' || before[sepIdx] == '-') && wordIdentTable[before[sepIdx-1]] {
					s := sepIdx - 1
					for s > 0 && wordIdentTable[before[s-1]] {
						s--
					}
					return before[s:q]
				}
			}
		}
	}
	return ""
}

// matchListBefore matches listBeforeRe (`([A-Za-z_][\w.-]*)(?:\\*["'`])?\s*(?:=>|[:=])\s*\[[^\[\]{}]*$`) ending at start.
func matchListBefore(input string, start int) string {
	from := max(0, start-maxReferenceLen)
	slice := input[from:start]
	lb := strings.LastIndexByte(slice, '[')
	if lb <= 0 {
		return ""
	}
	for i := lb + 1; i < len(slice); i++ {
		c := slice[i]
		if c == ']' || c == '{' || c == '}' {
			return ""
		}
	}
	q := lb
	for q > 0 && spaceByteTable[slice[q-1]] {
		q--
	}
	if q == 0 {
		return ""
	}
	if slice[q-1] == '>' && q >= 2 && slice[q-2] == '=' {
		q -= 2
	} else if slice[q-1] == ':' || slice[q-1] == '=' {
		q--
	} else {
		return ""
	}
	for q > 0 && spaceByteTable[slice[q-1]] {
		q--
	}
	if q > 0 && (slice[q-1] == '"' || slice[q-1] == '\'' || slice[q-1] == '`') {
		q--
		for q > 0 && slice[q-1] == '\\' {
			q--
		}
	}
	end := q
	s := end
	for s > 0 && identByteTable[slice[s-1]] {
		s--
	}
	for s < end && !isASCIILetter(slice[s]) && slice[s] != '_' {
		s++
	}
	if s < end {
		return slice[s:end]
	}
	return ""
}

// hasHashBefore matches hashBeforeRe (`(?i)(?:sha-?\d{1,3}|md5|vault:v\d+|ssh-(?:rsa|dss|ed25519)|ecdsa-[\w-]+)[ :=-]$`).
func hasHashBefore(before string) bool {
	n := len(before)
	if n < 4 {
		return false
	}
	last := before[n-1]
	if last != ' ' && last != ':' && last != '=' && last != '-' {
		return false
	}
	s := before[:n-1]
	m := len(s)
	c := asciiLowerTable[s[m-1]]
	if c >= '0' && c <= '9' {
		// sha-?\d{1,3}, md5, vault:v\d+, ssh-ed25519, or ecdsa-[\w-]+
		if c == '5' && hasSuffixFoldASCII(s, "md5") {
			return true
		}
		if c == '9' && hasSuffixFoldASCII(s, "ssh-ed25519") {
			return true
		}
		// Strip trailing digits for sha-?\d{1,3} and vault:v\d+.
		d := m
		for d > 0 && s[d-1] >= '0' && s[d-1] <= '9' {
			d--
		}
		if m-d <= 3 {
			if hasSuffixFoldASCII(s[:d], "sha") || hasSuffixFoldASCII(s[:d], "sha-") {
				return true
			}
		}
		if hasSuffixFoldASCII(s[:d], "vault:v") {
			return true
		}
	} else if c == 'a' && hasSuffixFoldASCII(s, "ssh-rsa") {
		return true
	} else if c == 's' && hasSuffixFoldASCII(s, "ssh-dss") {
		return true
	}
	// Check ecdsa-[\w-]+
	if wordIdentTable[s[m-1]] || s[m-1] == '-' {
		p := m
		for p > 0 && (wordIdentTable[s[p-1]] || s[p-1] == '-') {
			p--
		}
		if m-p >= 7 && containsFoldASCII(s[p:m], "ecdsa-") {
			return hashBeforeRe.MatchString(before[p:])
		}
	}
	return false
}

// hintBefore returns what the name of the token from start to end says about it.
func hintBefore(input string, start, end int, key string) nameHint {
	from := max(0, start-maxPairLen)
	before := input[from:start]
	if len(before) > 0 {
		last := before[len(before)-1]
		if hasHashBefore(before) {
			return saysHarmless
		}
		if hasARNBefore(input, start) {
			return saysHarmless
		}
		if last == '.' && strings.HasSuffix(before, ".google.") && documentURLRe.MatchString(before) {
			return saysHarmless
		}
		if name := matchNameBefore(before); name != "" {
			return hintOf(name)
		}
	}
	if name := matchListBefore(input, start); name != "" {
		return hintOf(name)
	}
	// In a longer text the name of the text says nothing about one word of it.
	if end-start <= len(input) && strings.TrimSpace(input) == input[start:end] {
		return hintOf(key)
	}
	return saysNothing
}

func hasHarmlessTokenPrefix(token string) bool {
	if len(token) < 5 {
		return false
	}
	switch token[0] {
	case 'A':
		return strings.HasPrefix(token, "AAAAB3NzaC1") || strings.HasPrefix(token, "AAAAC3NzaC1") ||
			strings.HasPrefix(token, "AAAAE2VjZHNh") || strings.HasPrefix(token, "AAAAGnNrLXNza")
	case 's':
		return strings.HasPrefix(token, "sha1-") || strings.HasPrefix(token, "sha256-") ||
			strings.HasPrefix(token, "sha384-") || strings.HasPrefix(token, "sha512-")
	}
	return false
}

// isHarmlessToken reports whether a token that looks random is known to be no secret.
func isHarmlessToken(token string) bool {
	if hasHarmlessTokenPrefix(token) {
		return true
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
	if len(s)%4 == 1 {
		return nil, false
	}
	hasURL := false
	hasStd := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' || c == '_' {
			hasURL = true
		} else if c == '+' || c == '/' {
			hasStd = true
		}
	}
	if hasURL && hasStd {
		return nil, false
	}
	enc := base64.RawStdEncoding
	if hasURL {
		enc = base64.RawURLEncoding
	}
	out, err := enc.DecodeString(s)
	return out, err == nil
}

// decodeBase64Into decodes s into buf (growing if needed) with zero heap allocations for small inputs.
func decodeBase64Into(s string, buf []byte) ([]byte, bool) {
	s = strings.TrimRight(s, "=")
	if len(s)%4 == 1 {
		return nil, false
	}
	hasURL := false
	hasStd := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' || c == '_' {
			hasURL = true
		} else if c == '+' || c == '/' {
			hasStd = true
		}
	}
	if hasURL && hasStd {
		return nil, false
	}
	enc := base64.RawStdEncoding
	if hasURL {
		enc = base64.RawURLEncoding
	}
	need := enc.DecodedLen(len(s))
	if need > len(buf) {
		buf = make([]byte, need)
	}
	var srcStack [384]byte
	var src []byte
	if len(s) <= len(srcStack) {
		src = srcStack[:len(s)]
		copy(src, s)
	} else {
		src = []byte(s)
	}
	n, err := enc.Decode(buf, src)
	if err != nil {
		return nil, false
	}
	return buf[:n], true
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
