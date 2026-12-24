package scrub

import (
	"regexp"
	"sort"
	"strings"
)

// This file finds secrets in formats where no "=" or ":" stands between the name and the value:
//
//	<password>hunter2</password>
//	requirepass hunter2
//	CREATE USER app IDENTIFIED BY 'hunter2'
//	echo hunter2 | docker login --password-stdin
//	aws ssm put-parameter --name /db/password --value hunter2

// A textFormat matches one way to write a secret. The group v is the secret. The group k, if there is one,
// must be the name of a secret.
type textFormat struct {
	hints []string // the text must contain one of these, in lower case
	re    *regexp.Regexp
	// check decides about a match, after the name was checked. It may be nil.
	check func(name, value string) bool
}

const (
	// shellWord matches an argument, which may be quoted. A command goes on after a "\" at the end of a line.
	shellWord  = `(?:"(?:[^"\\\n]|\\.)*"|'[^'\n]*'|[^\s"'|;&<>()]+)`
	shellSpace = `(?:[ \t]|\\\r?\n)+`
	// shellRest matches what else may stand in a command.
	shellRest = `(?:[^\n|;&\\]|\\\r?\n|\\.)*?`
	xmlText   = `\s*(?:<!\[CDATA\[)?(?P<v>[^<>]+?)(?:\]\]>)?\s*</`
	configEnd = `[ \t]*;?[ \t\r]*$`
)

var commandFormats = []textFormat{
	{hints: []string{"--value", "--string-value", "--secret-value", "--body", "--data"}, re: regexp.MustCompile(
		`--(?:name|key|id|secret-id|secret-name|parameter-name|variable|env)[ =]["']?(?P<k>[^\s"']+)["']?` + shellSpace + `(?:` + shellRest + shellSpace + `)?--(?:string-|secret-)?(?:value|body|data)(?:=|` + shellSpace + `)(?P<v>` + shellWord + `)`)},
	{hints: []string{"--value", "--string-value", "--secret-value", "--body", "--data"}, re: regexp.MustCompile(
		`--(?:string-|secret-)?(?:value|body|data)(?:=|` + shellSpace + `)(?P<v>` + shellWord + `)` + shellSpace + `(?:` + shellRest + shellSpace + `)?--(?:name|key|id|secret-id|secret-name|parameter-name|variable|env)[ =]["']?(?P<k>[^\s"']+)`)},
	{hints: []string{"secret set", "variable set"}, re: regexp.MustCompile(`\b(?:gh|glab)\s+(?:secret|variable)\s+set\b` + shellRest + `(?:--body|-b|--value|-v)(?:=|` + shellSpace + `)(?P<v>` + shellWord + `)`)},
	{hints: []string{"vault"}, re: regexp.MustCompile(`\bvault` + shellSpace + `login` + shellSpace + `(?:-\S+` + shellSpace + `)*(?P<v>[^\s"'=-][^\s"'=]*)(?:\s|["']|$)`), check: isGeneratedOrMixed},
	{hints: []string{"htpasswd"}, re: regexp.MustCompile(`\bhtpasswd` + shellSpace + `(?:-[A-Za-z]+(?:` + shellSpace + `\d+)?` + shellSpace + `)*-[A-Za-z]*b[A-Za-z]*` + shellSpace + `(?:-[A-Za-z]+(?:` + shellSpace + `\d+)?` + shellSpace + `)*(?:` + shellWord + shellSpace + `){1,2}?(?P<v>` + shellWord + `)[ \t]*(?:$|[\r\n|;&>)"'])`)},
	{hints: []string{" set ", " put ", " add "}, re: regexp.MustCompile(`\b(?:set|put|add)` + shellSpace + `(?:--?[\w-]+(?:=\S+)?` + shellSpace + `)*["']?(?P<k>[^\s"'=]+)["']?` + shellSpace + `(?P<v>` + shellWord + `)`), check: isConfigValue},
	{hints: []string{"config set"}, re: regexp.MustCompile(`\bconfig` + shellSpace + `set` + shellSpace + `(?:` + shellRest + shellSpace + `)?--secret` + shellSpace + `["']?[^\s"'=]+["']?` + shellSpace + `(?P<v>` + shellWord + `)`)},
	{hints: []string{"schtasks", "cmdkey", "psexec", "setspn", "msiexec"}, re: regexp.MustCompile(`(?i)\s/(?:rp|pass(?:word)?|p)[: =]["']?(?P<v>[^\s"']+)`)},
	{re: regexp.MustCompile(`(?:\s|^)(?:-u|--user|--auth|--basic|--credentials?)(?:=|` + shellSpace + `)["']?[\w.@-]+:(?P<v>[^\s"':]+)["']?(?:\s|$)`), check: isPassword},
	{hints: []string{"alias set", "host add"}, re: regexp.MustCompile(`\bmc` + shellSpace + `(?:alias` + shellSpace + `set|config` + shellSpace + `host` + shellSpace + `add)` + shellSpace + shellWord + shellSpace + shellWord + shellSpace + shellWord + shellSpace + `(?P<v>` + shellWord + `)`)},
	{hints: []string{"add_user", "change_password"}, re: regexp.MustCompile(`\b(?:add_user|change_password)` + shellSpace + shellWord + shellSpace + `(?P<v>` + shellWord + `)`)},
	{hints: []string{"net user"}, re: regexp.MustCompile(`(?i)\bnet` + shellSpace + `user` + shellSpace + shellWord + shellSpace + `(?P<v>` + shellWord + `)` + shellSpace + `/add`)},
	{hints: []string{"net use"}, re: regexp.MustCompile(`(?i)\bnet` + shellSpace + `use\b[^\n]*?\s/user:\S+` + shellSpace + `(?P<v>[^\s"'/][^\s"']*)`)},
	{hints: []string{"net use"}, re: regexp.MustCompile(`(?i)\bnet` + shellSpace + `use` + shellSpace + `(?:\w:|\*)?\s*\\\\\S+` + shellSpace + `(?P<v>[^\s"'/][^\s"']*)` + shellSpace + `/user:`)},
	{hints: []string{"http-basic"}, re: regexp.MustCompile(`\bhttp-basic\.\S+` + shellSpace + shellWord + shellSpace + `(?P<v>` + shellWord + `)`)},
	{hints: []string{"--cert", "-e "}, re: regexp.MustCompile(`(?:\s|^)(?:-E|--(?:proxy-)?cert)(?:=|` + shellSpace + `)["']?[^\s"':]+:(?P<v>[^\s"']+)`)},
	{hints: []string{"securestring"}, re: regexp.MustCompile(`(?i)ConvertTo-SecureString` + shellSpace + `(?:-(?:AsPlainText|Force)` + shellSpace + `)*(?:-String` + shellSpace + `)?(?P<v>` + shellWord + `)`)},
	{hints: []string{"smbclient", "mount", "rpcclient", "lftp", "smb"}, re: regexp.MustCompile(`(?:\s|^)(?:-U|-u|--user)(?:=|` + shellSpace + `)?["']?[\w.\\/-]+[%,](?P<v>[^\s"']+)`)},
	{hints: []string{"auth "}, re: regexp.MustCompile(`(?:redis-cli\b` + shellRest + shellSpace + `|(?m:^)[ \t]*)AUTH` + shellSpace + `(?:\w+` + shellSpace + `)?(?P<v>` + shellWord + `)[ \t]*(?:$|[\r\n|;&>)"'])`)},
}

var textFormats = []textFormat{
	// XML
	{hints: []string{"</"}, re: regexp.MustCompile(`<(?:[\w.-]+:)?(?P<k>[\w.-]+)(?:\s[^<>]*)?>` + xmlText)},
	{hints: []string{"</"}, re: regexp.MustCompile(`<(?:[\w-]+[:-])?(?:name|key|id|property)(?:\s[^<>]*)?>\s*(?P<k>[^<>]{1,128}?)\s*</[\w:.-]+>\s*<(?:[\w-]+[:-])?(?:value|val|string|data)(?:\s[^<>]*)?>` + xmlText)},
	{hints: []string{"</"}, re: regexp.MustCompile(`<[\w:.-]+\s[^<>]*\b(?:name|key|id|property)\s*=\s*["'](?P<k>[^"'<>]{1,128})["'][^<>]*[^/<>]?>\s*(?:<(?:[\w-]+:)?(?:value|val|string)>)?` + xmlText)},

	// SQL
	{hints: []string{"identified", "password"}, re: regexp.MustCompile(`(?i)\b(?:identified\s+(?:with\s+["'\w]+\s+)?(?:by|as)(?:\s+password)?\s+|password\s*\(\s*|(?:(?:un)?encrypted\s+)?password\s+)[NE]?'(?P<v>(?:[^'\\\n]|''|\\.)+)'`)},
	{hints: []string{"identified"}, re: regexp.MustCompile(`(?i)\b(?:user|role|to)\s+(?:if\s+(?:not\s+)?exists\s+)?["'` + "`" + `]?[\w.@%$"'` + "`" + `-]+\s+identified\s+(?:with\s+["'\w]+\s+)?by\s+["]?(?P<v>[^\s"';]+)`)},

	// The arguments of functions: getenv("DB_PASSWORD", "hunter2"), login("app", "hunter2")
	{hints: []string{","}, re: regexp.MustCompile(`["'](?P<k>[\w./-]+)["']\s*,\s*[bru]?(?P<v>"[^"\n]+"|'[^'\n]+')`), check: isArgumentValue},
	{hints: []string{"auth", "login", "credential"}, re: regexp.MustCompile(`(?i)(?:\b(?:login|authenticate|set_?credentials|\w*credentials?)|auth)\s*=?\s*\(\s*[bru]?["'][^"'\n]*["']\s*,\s*[bru]?(?P<v>"[^"\n]+"|'[^'\n]+')\s*\)`)},
	// new PDO(address, user, password), DriverManager.getConnection(url, user, password)
	{hints: []string{"pdo", "mysqli", "connect"}, re: regexp.MustCompile(`(?i)\b(?:PDO|mysqli(?:_connect)?|\w*connect(?:ion)?)\s*\(\s*(?:"[^"\n]*"|'[^'\n]*')\s*,\s*(?:"[^"\n]*"|'[^'\n]*'|\$?\w+)\s*,\s*(?P<v>"[^"\n]+"|'[^'\n]+')`)},
	{hints: []string{"<<\""}, re: regexp.MustCompile(`(?P<k>[a-z]\w*)\s*,\s*<<"(?P<v>[^"\n]+)">>`)},

	// Quotes that are more than a pair: """x""" and 'it'\''s'
	{hints: []string{`"""`}, re: regexp.MustCompile(`(?P<k>[A-Za-z_][\w.-]*)["']?\s*[:=]\s*"""(?P<v>[^"]+)"""`)},
	{hints: []string{`\''`}, re: regexp.MustCompile(`(?P<k>[A-Za-z_][\w.-]*)=(?P<v>'[^'\n]*'(?:\\''[^'\n]*')+)`)},

	// A default inside a reference: {{ .Values.password | default "hunter2" }}
	{hints: []string{"{{"}, re: regexp.MustCompile(`(?P<k>[A-Za-z_][\w.-]*)["']?\s*[:=]\s*["']?\{\{-?(?:\s*|[^"'\n{}]*\bdefault[\s(]+)["'](?P<v>[^"'\n]+)["'][^\n{}]*\}\}`)},
	{hints: []string{"$("}, re: regexp.MustCompile(`(?P<k>[A-Za-z_][\w.-]*)=["']?\$\((?:echo|printf)(?:[ \t]+-\w+)*[ \t]+(?P<v>` + shellWord + `)[^\n()]*\)`)},
	{hints: []string{"=("}, re: regexp.MustCompile(`(?m)(?:^|[\s;])(?P<k>[A-Za-z_]\w*)=\([ \t]*(?P<v>[^()\n]+?)[ \t]*\)`), check: isConfigValue},
	{hints: []string{"${"}, re: regexp.MustCompile(`(?P<k>[A-Za-z_][\w.-]*)["']?\s*[:=]\s*["']?\$\{\w+:?[-=](?P<v>[^}$\n]+)\}`)},

	// A line of an .env file: "&" and ";" belong to the value.
	{hints: []string{"="}, re: regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?(?P<k>[A-Z_][A-Z0-9_]*)=(?P<v>[^\s"'$<][^\s"'$]*)[ \t\r]*$`)},

	// Users of Kafka, PPP, IPsec, SNMP, chpasswd and expect
	{hints: []string{"loginmodule"}, re: regexp.MustCompile(`\buser_[\w.-]+\s*=\s*\\*"(?P<v>[^"\\\n]+)`)},
	{hints: []string{"chap-secrets", "pap-secrets"}, re: regexp.MustCompile(`(?m)^[ \t]*[^\s#]+[ \t]+[^\s#]+[ \t]+(?P<v>"[^"\n]+"|[^\s"#]+)(?:[ \t]+[\d.*/-]+)?[ \t\r]*$`), check: isConfigValue},
	{hints: []string{"createuser"}, re: regexp.MustCompile(`(?m)^[ \t]*createUser[ \t]+(?:-e[ \t]+\S+[ \t]+)?\S+[ \t]+(?:SHA|MD5)[\w-]*[ \t]+(?P<v>"[^"\n]+"|\S+)`)},
	{hints: []string{"createuser"}, re: regexp.MustCompile(`(?m)^[ \t]*createUser[ \t][^\n]*[ \t](?:AES|DES)[\w-]*[ \t]+(?P<v>"[^"\n]+"|\S+)`)},
	{hints: []string{"login=", "credentials="}, re: regexp.MustCompile(`(?i)\b(?:login|credentials?)=["']?[\w.@\\-]+:(?P<v>[^\s"':]+)`), check: isPassword},
	// Lines with user:password in a file of secrets. In YAML a space stands behind the colon.
	{hints: []string{"secret", "passw", "credential", "auth"}, re: regexp.MustCompile(`(?m)^[a-z_][\w.@-]*:(?P<v>[^\s:"'/]+)[ \t\r]*$`), check: isPassword},
	{hints: []string{"psk"}, re: regexp.MustCompile(`\bPSK\s+(?P<v>"[^"\n]+"|'[^'\n]+'|0[sx]\S+)`)},
	{hints: []string{"community", "com2sec"}, re: regexp.MustCompile(`(?m)^[ \t]*r[ow]community6?[ \t]+(?P<v>[^\s#]+)`), check: func(_, v string) bool { return v != "public" }},
	{hints: []string{"chpasswd"}, re: regexp.MustCompile(`(?m)^[ \t]*(?:-[ \t]+)?["']?[a-z_][\w.-]*:(?P<v>[^\s:"']{4,})["']?[ \t\r]*$`), check: isConfigValue},
	{hints: []string{"expect"}, re: regexp.MustCompile(`\bsend(?:_user)?\s+(?:--\s+)?"(?P<v>[^"\\\n]+)\\+[rn]"`), check: func(_, v string) bool { return looksLikePassword(v) }},

	// Lines with a name, a space and a value.
	{hints: []string{"requirepass", "masterauth", "bindpw", "rootpw", "auth-pass", "auth_pass", "rootbindpw", "sasl_passwd", "ldap_default_authtok"}, re: regexp.MustCompile(`(?im)^[ \t]*(?:requirepass|masterauth|(?:root)?bindpw|rootpw|(?:sentinel[ \t]+)?auth[-_]pass(?:[ \t]+[\w.-]+)?|ldap_default_authtok)[ \t]+(?:--\w+[ \t]+)*["']?(?P<v>[^\s"'#;=-][^\s"'#;]*)`)},
	{re: regexp.MustCompile(`(?m)^[ \t]*(?P<k>[A-Za-z_][\w.-]*)[ \t]+(?P<v>"[^"\n]+"|'[^'\n]+'|[^\s"';=:{(\[]\S*?)` + configEnd), check: isConfigValue},
	{re: regexp.MustCompile(`(?m)^[ \t]*(?:[a-z][\w-]*|SetEnv|RequestHeader[ \t]+set|Header[ \t]+set)[ \t]+["']?\$?(?P<k>[A-Za-z_][\w.-]*)["']?[ \t]+(?:\d[ \t]+)?(?P<v>"[^"\n]+"|'[^'\n]+'|[^\s"';=:{(\[]\S*?)` + configEnd), check: isConfigValue},
	{hints: []string{"env ", "arg ", "setx "}, re: regexp.MustCompile(`(?mi)^[ \t]*(?:ENV|setx)[ \t]+(?P<k>[\w.-]+)[ \t]+(?P<v>[^\s=][^\n]*?)[ \t\r]*$`)},
	{hints: []string{"login", "user", "uid"}, re: regexp.MustCompile(`(?i)\b(?:login|user|username|uid|account)\s+["']?[^\s"']+["']?\s+(?:password|passwd|pass|pwd)\s+(?:\d\s+)?(?P<v>"[^"\n]+"|'[^'\n]+'|[^\s"']+)`), check: isConfigValue},
	{hints: []string{"user ", "setuser"}, re: regexp.MustCompile(`(?im)^[ \t]*(?:acl[ \t]+setuser|user)[ \t]+\S+[ \t][^\n]*?[ \t]>(?P<v>\S+)`)},
	// .pgpass
	{re: regexp.MustCompile(`(?m)(?:^|["'\s])[\w.*-]+:(?:\d{4,5}|\*):[\w*-]+:[\w*.@-]+:(?P<v>[^\s:"'/]+)["']?[ \t\r]*$`)},

	// Values with spaces on a line of YAML.
	{hints: []string{"\n"}, re: regexp.MustCompile(`(?m)^[ \t]*(?:-[ \t]+)?["']?(?P<k>[\w./-]+)["']?:[ \t]+(?P<v>(?:[^\s"'{\[|>&*!#]|\[REDACTED:)[^\n]*?)(?:[ \t]+#[^\n]*)?[ \t\r]*$`), check: isYAMLText},
	{hints: []string{"authorization"}, re: regexp.MustCompile(`(?i)\bauthorization(?:\\*["'])?(?:\]?\s*(?:=>|[:=])|["']\s*,)\s*(?:\\*["'])?(?P<v>[^\s"'\\,;{}()<>]{8,})(?:[\s"'\\,;})]|$)`), check: isCredential},
}

// findFormattedSecrets finds secrets in the formats of this file.
func findFormattedSecrets(input string) []rawReplacement {
	lower := strings.ToLower(input)
	repls := matchFormats(textFormats, input, lower)
	repls = append(repls, findCommandSecrets(input, lower)...)
	repls = append(repls, findOpenQuotes(input)...)
	repls = append(repls, findTableCells(input, '|')...)
	repls = append(repls, findTableCells(input, ',')...)
	return mergeReplacements(repls)
}

// findCommandSecrets finds the secrets that depend on their place in a command.
func findCommandSecrets(input, lower string) []rawReplacement {
	repls := matchFormats(commandFormats, input, lower)
	if strings.Contains(lower, "--from-literal") {
		joined := strings.ReplaceAll(input, "\\\n", "  ") // a command may go on in the next line
		for _, loc := range fromLiteralRe.FindAllStringSubmatchIndex(input, -1) {
			if line := joined[strings.LastIndexByte(joined[:loc[0]], '\n')+1 : loc[0]]; strings.Contains(line, "secret") {
				repls = appendCandidate(repls, input, loc[2], loc[3])
			}
		}
	}
	return append(repls, findPipedSecrets(input, lower)...)
}

func matchFormats(formats []textFormat, input, lower string) []rawReplacement {
	var repls []rawReplacement
	for _, f := range formats {
		v := f.re.SubexpIndex("v")
		if v < 0 || !containsAny(lower, f.hints) {
			continue
		}
		k := f.re.SubexpIndex("k")
		for from := 0; from < len(input); {
			loc := f.re.FindStringSubmatchIndex(input[from:])
			if loc == nil {
				break
			}
			start, end := from+loc[2*v], from+loc[2*v+1]
			name := ""
			if k >= 0 {
				name = input[from+loc[2*k] : from+loc[2*k+1]]
			}
			// The end of one match can be the beginning of the next.
			next := from + loc[1]
			if start >= from && next > end {
				next = end
			}
			from = max(next, from+loc[0]+1)
			if start, end = withoutQuotes(input, start, end); k >= 0 && (!isSecretOption(elementKey(name)) || nginxPassRe.MatchString(name)) || isUpstream(name, input[start:end]) || f.check != nil && !f.check(name, input[start:end]) {
				continue
			}
			repls = appendCandidate(repls, input, start, end)
		}
	}
	return repls
}

func containsAny(s string, hints []string) bool {
	for _, hint := range hints {
		if strings.Contains(s, hint) {
			return true
		}
	}
	return len(hints) == 0
}

func appendCandidate(repls []rawReplacement, input string, start, end int) []rawReplacement {
	if start, end = withoutQuotes(input, start, end); end > start && isSecretKeyValueCandidate("", input[start:end]) {
		repls = append(repls, rawReplacement{start: start, end: end})
	}
	return repls
}

// isConfigValue reports whether the word after the name of a secret is its value, and not the next word
// of a sentence such as "password reset".
func isConfigValue(_, value string) bool {
	value = strings.TrimRight(value, ".,:;!?\\")
	return strings.Trim(value, "0123456789.") != "" && !strings.HasPrefix(value, "[[") && strings.ContainsFunc(value, func(r rune) bool { return (r < 'a' || r > 'z') && r != '-' }) &&
		!strings.HasPrefix(value, "-") && !strings.HasSuffix(value, "(") && !strings.HasSuffix(value, "{")
}

// isArgumentValue is isConfigValue for a string behind the name of a secret and a comma, which can also be
// the next name in a list.
func isArgumentValue(name, value string) bool {
	return isConfigValue(name, value) && !identifierRe.MatchString(value)
}

func isPassword(_, value string) bool {
	return looksLikePassword(value) || looksRandom(value, true)
}

func isGeneratedOrMixed(_, value string) bool {
	return strings.ContainsAny(value, "0123456789.")
}

// isYAMLText reports whether the rest of a line belongs to a secret. "Password: ask the platform team"
// is a sentence, and only its first word is redacted.
func isYAMLText(name, value string) bool {
	if name[0] >= 'A' && name[0] <= 'Z' && strings.ToLower(name[1:]) == name[1:] || !strings.ContainsAny(value, " \t") {
		return false
	}
	return !strings.Contains(value, ": ") && !strings.Contains(value, "{{")
}

// isCredential reports whether the value of an Authorization header holds the credentials themselves, and
// not only their type.
func isCredential(_, value string) bool {
	switch strings.ToLower(value) {
	case "bearer", "basic", "digest", "negotiate", "token", "apikey", "required", "optional", "disabled", "enabled":
		return false
	}
	return !isAuthorizationType(value)
}

// isAuthorizationType matches values such as AWS_IAM, which API Gateway has under "authorization".
func isAuthorizationType(value string) bool {
	return strings.Trim(value, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") == ""
}

var (
	// identifierRe matches names such as DB_HOST, db_host and ecr:BatchGetImage.
	identifierRe  = regexp.MustCompile(`^(?:[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+|[a-z][a-z0-9]*(?:_[a-z][a-z0-9]*)+|[a-z][a-z0-9-]*:[A-Z*]\w*\*?)$`)
	nginxPassRe   = regexp.MustCompile(`^(?:proxy|fastcgi|uwsgi|scgi|grpc|memcached)_pass$`)
	fromLiteralRe = regexp.MustCompile(`--from-literal(?:=|\s+)["']?[\w.-]+=(` + shellWord + `)`)
	pipedRe       = regexp.MustCompile(`\b(?:echo|printf|Write-Output)\b((?:[^|\n"']|"(?:[^"\\]|\\.)*"|'[^']*'|\\\n)*)\|((?:[^\n\\]|\\\r?\n|\\.)*)`)
	hereStringRe  = regexp.MustCompile(`([^\n]*)<<<\s*(` + shellWord + `)`)
	// readsSecretRe matches a command that reads a secret from its standard input.
	readsSecretRe = regexp.MustCompile(`--password-stdin|--with-token|--[\w-]*(?:pass|token|secret|key)[\w-]*[ =](?:-|/dev/stdin|stdin)(?:\s|$)|--(?:pass|token|secret|key)[\w-]*-stdin|\bchpasswd\b|\bpasswd\b[^|]*--stdin|` +
		`\bsudo\s+(?:-\S+\s+)*-\w*S|passphrase-fd[ =]0|\bpass(?:in|out)?[ =]stdin|\bcryptsetup\b|\bsmbpasswd\b|\bkinit\b|\bsecrets?\s+(?:versions\s+add|create|set|put)\b|\bvault\s+(?:login|kv\s+put|write)\b|` +
		`\bsecret\s+create\b|\bpass\s+insert\b|\bwg\s+pubkey\b`)
	wordRe = regexp.MustCompile(shellWord)
)

// findPipedSecrets finds the secrets that a command reads from its standard input.
func findPipedSecrets(input, lower string) []rawReplacement {
	var repls []rawReplacement
	add := func(command string, start, end int) {
		start, end = withoutQuotes(input, start, end)
		if strings.Contains(command, "chpasswd") {
			if i := strings.IndexByte(input[start:end], ':'); i >= 0 {
				start += i + 1
			}
		}
		end = start + len(strings.TrimSuffix(input[start:end], `\n`))
		repls = appendCandidate(repls, input, start, end)
	}
	if strings.Contains(input, "|") && containsAny(lower, []string{"echo", "printf", "write-output"}) {
		for _, loc := range pipedRe.FindAllStringSubmatchIndex(input, -1) {
			command := input[loc[4]:loc[5]]
			if !readsSecretRe.MatchString(command) {
				continue
			}
			words := wordRe.FindAllStringIndex(input[loc[2]:loc[3]], -1)
			for i := len(words) - 1; i >= 0; i-- {
				start, end := loc[2]+words[i][0], loc[2]+words[i][1]
				if word := input[start:end]; word[0] == '-' || strings.Trim(word, `"'`) == `%s\n` || strings.Trim(word, `"'`) == "%s" {
					break
				}
				add(command, start, end)
				if !strings.Contains(command, "chpasswd") {
					break
				}
			}
		}
	}
	if strings.Contains(input, "<<<") {
		for _, loc := range hereStringRe.FindAllStringSubmatchIndex(input, -1) {
			if command := input[loc[2]:loc[3]]; readsSecretRe.MatchString(command) {
				add(command, loc[4], loc[5])
			}
		}
	}
	return repls
}

// openQuoteRe matches a name and the quote after its separator.
var openQuoteRe = regexp.MustCompile(`([A-Za-z_][\w.-]*)["']?\]?\s*(?:=>|:=|[:=])\s*(["'])`)

// findOpenQuotes finds quoted values that span lines, or whose quote is never closed.
func findOpenQuotes(input string) []rawReplacement {
	if !strings.Contains(input, "\n") {
		return nil
	}
	var repls []rawReplacement
	for _, loc := range openQuoteRe.FindAllStringSubmatchIndex(input, -1) {
		start, quote := loc[5], input[loc[4]]
		line := strings.TrimRight(lineAt(input, start), "\r")
		if !isSecretKey(input[loc[2]:loc[3]]) || closesQuote(line, quote) || line == "" && start == len(input) {
			continue
		}
		// After an odd number of quotes this one ends a text, as in "Enter the password: ".
		before := input[strings.LastIndexByte(input[:loc[4]], '\n')+1 : loc[4]]
		if strings.Count(before, string(quote))%2 == 1 {
			continue
		}
		end := start + len(line)
		for i, lines := start+len(line), 0; i < min(len(input), start+4*maxReferenceLen) && lines < 40; i++ {
			if input[i] == '\n' {
				lines++
			}
			if input[i] == quote && input[i-1] != '\\' {
				// The quote of the next value closes nothing.
				if rest := lineAt(input, i+1); strings.TrimLeft(rest, " \t\r,;)}]") == "" || strings.HasPrefix(strings.TrimLeft(rest, " \t"), "#") {
					end = i
				}
				break
			}
		}
		repls = appendCandidate(repls, input, start, end)
	}
	return repls
}

func closesQuote(line string, quote byte) bool {
	for i := 0; i < len(line); i++ {
		if line[i] == '\\' {
			i++
		} else if line[i] == quote {
			return true
		}
	}
	return false
}

// csvHeaderRe matches the first line of a CSV file with at least two columns.
var csvHeaderRe = regexp.MustCompile(`^[ \t]*"?[A-Za-z][\w -]*"?(?:,"?[A-Za-z][\w -]*"?)+\r?$`)

// noCellValues are what documentation has in the cell behind the name of a variable.
var noCellValues = map[string]struct{}{
	"string": {}, "bool": {}, "boolean": {}, "number": {}, "int": {}, "integer": {}, "any": {}, "list": {}, "map": {}, "object": {},
	"yes": {}, "no": {}, "n/a": {}, "required": {}, "optional": {}, "sensitive": {}, "secret": {}, "value": {}, "description": {}, "type": {}, "default": {}, "resource": {}, "module": {}, "data": {},
}

// findTableCells finds secrets in the tables of Markdown, next to their name or below it, and in CSV below
// their name.
func findTableCells(input string, separator byte) []rawReplacement {
	sep, isCSV := string(separator), separator == ','
	if n := strings.Count(input, sep); n < 2 || !isCSV && n < 3 {
		return nil
	}
	var repls []rawReplacement
	var columns map[int]bool // the columns whose header is the name of a secret
	inTable, width := false, 0
	for pos := 0; pos < len(input); {
		line := lineAt(input, pos)
		at := pos
		pos += len(line) + 1
		n := strings.Count(line, sep)
		isRow := n >= 2 && strings.HasPrefix(strings.TrimLeft(line, " \t"), sep)
		if isCSV {
			isRow = inTable && n == width || !inTable && csvHeaderRe.MatchString(line)
		}
		if !isRow {
			columns, inTable = nil, false
			continue
		}
		width = n
		isHeader := !inTable
		inTable = true
		if isHeader {
			columns = make(map[int]bool)
		}
		afterName := false
		for i, cell := range strings.Split(line, sep) {
			text := strings.Trim(cell, " \t\r*`_\"")
			start := at + strings.Index(cell, text)
			at += len(cell) + 1
			_, noValue := noCellValues[strings.ToLower(text)]
			isName := isSecretKey(text)
			if !isName && !noValue && text != "" && strings.Trim(text, ":-") != "" && !strings.ContainsAny(text, " \t") && (afterName && !isCSV || columns[i]) {
				repls = appendCandidate(repls, input, start, start+len(text))
			}
			if isHeader {
				columns[i] = isName
			}
			afterName = isName
		}
	}
	return repls
}

// argumentFormats finds the secrets in a list of arguments that depend on their place in the command. It
// returns their spans by index.
func argumentFormats(args []string) map[int]rawReplacement {
	var text strings.Builder
	starts := make([]int, len(args))
	for i, arg := range args {
		// Inside an argument a space must not end it.
		if i > 0 {
			text.WriteByte(' ')
		}
		starts[i] = text.Len()
		text.WriteString(strings.Map(func(r rune) rune {
			if strings.ContainsRune(" \t\r\n|;&<>()\"'\\", r) {
				return '_'
			}
			return r
		}, arg))
	}
	input := text.String()
	if len(input) != starts[len(starts)-1]+len(args[len(args)-1]) {
		return nil
	}
	var spans map[int]rawReplacement
	for _, r := range findCommandSecrets(input, strings.ToLower(input)) {
		i := sort.SearchInts(starts, r.start+1) - 1
		if r.end <= starts[i]+len(args[i]) {
			if spans == nil {
				spans = make(map[int]rawReplacement)
			}
			spans[i] = rawReplacement{start: r.start - starts[i], end: r.end - starts[i]}
		}
	}
	return spans
}
