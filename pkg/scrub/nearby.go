package scrub

import (
	"regexp"
	"strings"
)

// This file finds passwords that people chose, in any syntax: a word that looks like a password, on a
// line that names a secret and does not say what else the word is.
//
//	define('DB_PASSWORD', 'Gravel-Moose-5');
//	sed -i "s/__DB_PASSWORD__/Gravel-Moose-5/" app.conf
//	echo -n "Gravel-Moose-5" > /etc/app/db_password

const (
	// maxNameDistance is how far a password may stand behind the name of the secret on the same line, and
	// maxNameAhead how far before it.
	maxNameDistance = 120
	maxNameAhead    = 80
)

var (
	nameWordRe = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_.-]*`)
	// techWordRe matches the parts of names that contain digits.
	techWordRe = regexp.MustCompile(`(?i)oauth-?2(?:\.0)?|ec2|s3|sha-?\d+|base-?(?:32|58|64)|b64|x\.?509(?:v3)?|http-?[123](?:\.\d)?|utf-?(?:8|16)|ipv?[46]|k[38]s|log4j2?|route-?53|r53|md5|aes-?\d*|rsa-?\d+|ed25519|` +
		`p-?(?:256|384|521)|(?:tls|ssl)v?_?[123](?:[._]\d)?|win(?:32|64)|x86(?:_64)?|amd64|arm64|i18n|l10n|neo4j|db2|web3|saml-?2?|mp[34]|python-?[23](?:\.\d+)?|php\d*|(?:[ehpr]s|ps)(?:256|384|512)|h2|v\d+(?:[a-z]+\d+)?|oidc|pkcs-?\d+|pbkdf2|argon2(?:id?)?|level\d|tier\d|az\d|gp[23]|io[12]|t[234][a-z]?\.`)
	echoRe       = regexp.MustCompile(`\becho\s+-[neE]+\s+\\*["']?$`)
	envVarRe     = regexp.MustCompile(`\$[A-Z_][A-Z0-9_]+`)
	hostNameRe   = regexp.MustCompile(`^(?:[\w-]+\.)+[A-Za-z]{2,}\.?(?::\d+)?$`)
	userAtHostRe = regexp.MustCompile(`^[\w.-]+@(?:[\w-]+\.)+[\w-]+$`)
	versionRe    = regexp.MustCompile(`^[vV]?\d+\.\d[\w.+-]*$|^\d{1,4}[-/:]\d{1,2}[-/:T ]|^\d+(?:\.\d+)?[A-Za-z%]{1,3}$|^0x[0-9A-Fa-f]+$|^[A-Za-z][a-z]+-\d$`)
	writesRe     = regexp.MustCompile(`\b(?:echo|printf|print|cat|tee|Write-Output|Set-Content|Out-File)\b`)
)

// secretWords are names that say as much about their line as the names of secrets do.
var secretWords = map[string]struct{}{
	"auth": {}, "authenticate": {}, "login": {}, "pw": {}, "securestring": {}, "basicauth": {}, "httpbasicauth": {},
}

func namesSecretWord(word string) bool {
	var kt keyTokens
	kt.parse(word)
	if isSecretKeyTokens(&kt) {
		return true
	}
	if kt.n == 0 || kt.in(nonSecretKeyPrefixes, 0) {
		return false
	}
	return kt.in(secretWords, kt.n-1) || equalFoldASCII(word, "convertto-securestring")
}

// isPasswordByte reports whether c can be a part of a password outside of quotes.
func isPasswordByte(c byte) bool {
	return passwordByteTable[c]
}

// findNearbyPasswords finds the words that look like passwords on lines that name a secret.
func findNearbyPasswords(input string) []rawReplacement {
	var repls []rawReplacement
	for pos := 0; pos < len(input); {
		line := lineAt(input, pos)
		repls = append(repls, nearbyPasswords(input, pos, pos+len(line))...)
		pos += len(line) + 1
	}
	return repls
}

func nearbyPasswords(input string, from, to int) []rawReplacement {
	line := input[from:to]
	if len(line) < minKnownLen || !hasAnyNearbySecretStem(line) {
		return nil
	}
	var words []rawReplacement // that look like passwords
	for i := 0; i < len(line); {
		if !isPasswordByte(line[i]) {
			i++
			continue
		}
		if end := referenceEnd(line, i); end > 0 && !strings.ContainsAny(line[i:end], "\"'") && !strings.Contains(line[i:end], ":-") {
			i = end
			continue
		}
		start := i
		for i < len(line) && isPasswordByte(line[i]) {
			i++
		}
		if i-start >= 6 && i-start <= 128 {
			words = append(words, passwordsIn(line, start, i)...)
		}
	}
	if len(words) == 0 {
		return nil
	}
	var names [][]int // of secrets whose values are not found yet
	for _, loc := range nameWordRe.FindAllStringIndex(line, -1) {
		if namesSecretWord(line[loc[0]:loc[1]]) && !isMarked(line, loc[0], loc[1]) {
			names = append(names, loc)
		}
	}
	if len(names) == 0 {
		return nil
	}
	writes := writesRe.MatchString(line)
	var repls []rawReplacement
	for _, w := range words {
		for _, n := range names {
			behind := w.start >= n[1] && w.start-n[1] <= maxNameDistance
			ahead := writes && n[0] >= w.end && n[0]-w.end <= maxNameAhead
			if (behind || ahead) && !hasOwnName(line[:w.start]) {
				repls = append(repls, rawReplacement{start: from + w.start, end: from + w.end})
				break
			}
		}
	}
	return repls
}

// isMarked reports whether the name from start to end is a part of a marker, or stands right before the
// marker of its value.
func isMarked(line string, start, end int) bool {
	if start > 0 && (line[start-1] == '[' || line[start-1] == ':') && strings.Contains(line[max(0, start-10):end], "REDACTED") {
		return true
	}
	i := strings.Index(line[end:min(len(line), end+24)], "[REDACTED:")
	return i >= 0 && strings.Trim(line[end:end+i], " \t\"'`\\:=>()[],{") == ""
}

// hasOwnName reports whether the value behind the text before belongs to a name that is no secret.
func hasOwnName(before string) bool {
	if echoRe.MatchString(before) {
		return false
	}
	name := matchNameBefore(before[max(0, len(before)-maxPairLen):])
	if name == "" {
		return false
	}
	return !namesSecretWord(name) && !isValueField(name) && !isContentField(name) && hintOf(name) != saysMaybe
}

// passwordsIn returns the passwords in a word of a line. A "/" may be a part of one, or stand next to it as
// in s/NAME/password/.
func passwordsIn(line string, start, end int) []rawReplacement {
	word := line[start:end]
	// The rest of a value that was redacted, such as the host in a connection string, or of an ARN.
	if start > 0 && line[start-1] == ']' {
		return nil
	}
	if end < len(line) && (line[end] == '(' || line[end] == '=') || strings.HasPrefix(word, "/") && !strings.Contains(word, "//") {
		return nil
	}
	if strings.IndexByte(word, '/') < 0 {
		trimmed := strings.TrimRight(strings.TrimLeft(word, "-"), ".!?")
		if len(trimmed) < 6 || !looksLikePassword(trimmed) || hasARNBefore(line, start) {
			return nil
		}
		offset := start + strings.Index(word, trimmed)
		return []rawReplacement{{start: offset, end: end}}
	}
	if !strings.HasPrefix(word, "s/") || hasARNBefore(line, start) {
		return nil
	}
	var found []rawReplacement
	for _, part := range strings.Split(word, "/") {
		if looksLikePassword(part) {
			found = append(found, rawReplacement{start: start, end: start + len(part)})
		}
		start += len(part) + 1
	}
	return found
}

// looksLikePassword reports whether a word has the mix of characters that people give their passwords, and
// is no version, host name or identifier.
func looksLikePassword(s string) bool {
	// The expressions below are slow, and most words have only small letters.
	if len(s) < 6 || !mixesCharacters(s) || strings.IndexByte("$~%@#&*.", s[0]) >= 0 && !strings.ContainsAny(s[1:], "0123456789") || isPlaceholder(s) || HasRedaction(s) ||
		strings.IndexByte(s, '.') >= 0 && hostNameRe.MatchString(s) ||
		strings.IndexByte(s, '@') >= 0 && userAtHostRe.MatchString(s) ||
		versionRe.MatchString(s) ||
		len(s) == 36 && uuidRe.MatchString(s) ||
		strings.HasPrefix(s, "arn:") {
		return false
	}
	cleaned := s
	if strings.IndexByte(cleaned, '$') >= 0 {
		cleaned = envVarRe.ReplaceAllString(cleaned, "")
	}
	return mixesCharacters(techWordRe.ReplaceAllString(cleaned, ""))
}

func mixesCharacters(s string) bool {
	var lower, upper, digit, special bool
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		case strings.IndexByte("!@#$%^&*?+~", c) >= 0:
			special = true
		}
	}
	return lower && upper && (digit || special) || digit && special && (lower || upper)
}
