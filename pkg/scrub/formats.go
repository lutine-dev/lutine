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
	// localize, if non-empty, are lowercase substrings that MUST appear inside every match;
	// matching only scans a bounded window around each occurrence instead of the whole input.
	localize []string
	// localizePad is the window size before and after a localized hint (0 means enclosing line with \ continuations).
	localizePad int
	// lineFilter, if non-nil, quickly rejects a localized window before running re.
	lineFilter func(window string) bool
	re         *regexp.Regexp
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
	{hints: []string{"--value", "--string-value", "--secret-value", "--body", "--data"}, localize: []string{"--value", "--string-value", "--secret-value", "--body", "--data"}, re: regexp.MustCompile(
		`--(?:name|key|id|secret-id|secret-name|parameter-name|variable|env)[ =]["']?(?P<k>[^\s"']+)["']?` + shellSpace + `(?:` + shellRest + shellSpace + `)?--(?:string-|secret-)?(?:value|body|data)(?:=|` + shellSpace + `)(?P<v>` + shellWord + `)`)},
	{hints: []string{"--value", "--string-value", "--secret-value", "--body", "--data"}, localize: []string{"--value", "--string-value", "--secret-value", "--body", "--data"}, re: regexp.MustCompile(
		`--(?:string-|secret-)?(?:value|body|data)(?:=|` + shellSpace + `)(?P<v>` + shellWord + `)` + shellSpace + `(?:` + shellRest + shellSpace + `)?--(?:name|key|id|secret-id|secret-name|parameter-name|variable|env)[ =]["']?(?P<k>[^\s"']+)`)},
	{hints: []string{"secret set", "variable set"}, re: regexp.MustCompile(`\b(?:gh|glab)\s+(?:secret|variable)\s+set\b` + shellRest + `(?:--body|-b|--value|-v)(?:=|` + shellSpace + `)(?P<v>` + shellWord + `)`)},
	{hints: []string{"vault"}, localize: []string{"vault"}, re: regexp.MustCompile(`\bvault` + shellSpace + `login` + shellSpace + `(?:-\S+` + shellSpace + `)*(?P<v>[^\s"'=-][^\s"'=]*)(?:\s|["']|$)`), check: isGeneratedOrMixed},
	{hints: []string{"htpasswd"}, localize: []string{"htpasswd"}, re: regexp.MustCompile(`\bhtpasswd` + shellSpace + `(?:-[A-Za-z]+(?:` + shellSpace + `\d+)?` + shellSpace + `)*-[A-Za-z]*b[A-Za-z]*` + shellSpace + `(?:-[A-Za-z]+(?:` + shellSpace + `\d+)?` + shellSpace + `)*(?:` + shellWord + shellSpace + `){1,2}?(?P<v>` + shellWord + `)[ \t]*(?:$|[\r\n|;&>)"'])`)},
	{hints: []string{" set ", " put ", " add "}, localize: []string{" set ", " put ", " add ", "\tset ", "\tput ", "\tadd ", "\nset ", "\nput ", "\nadd "}, re: regexp.MustCompile(`\b(?:set|put|add)` + shellSpace + `(?:--?[\w-]+(?:=\S+)?` + shellSpace + `)*["']?(?P<k>[^\s"'=]+)["']?` + shellSpace + `(?P<v>` + shellWord + `)`), check: isConfigValue},
	{hints: []string{"config set"}, re: regexp.MustCompile(`\bconfig` + shellSpace + `set` + shellSpace + `(?:` + shellRest + shellSpace + `)?--secret` + shellSpace + `["']?[^\s"'=]+["']?` + shellSpace + `(?P<v>` + shellWord + `)`)},
	{hints: []string{"schtasks", "cmdkey", "psexec", "setspn", "msiexec"}, re: regexp.MustCompile(`(?i)\s/(?:rp|pass(?:word)?|p)[: =]["']?(?P<v>[^\s"']+)`)},
	{hints: []string{"-u", "--user", "--auth", "--basic", "--credential"}, localize: []string{"-u", "--user", "--auth", "--basic", "--credential"}, re: regexp.MustCompile(`(?:\s|^)(?:-u|--user|--auth|--basic|--credentials?)(?:=|` + shellSpace + `)["']?[\w.@-]+:(?P<v>[^\s"':]+)["']?(?:\s|$)`), check: isPassword},
	{hints: []string{"alias set", "host add"}, localize: []string{"mc"}, re: regexp.MustCompile(`\bmc` + shellSpace + `(?:alias` + shellSpace + `set|config` + shellSpace + `host` + shellSpace + `add)` + shellSpace + shellWord + shellSpace + shellWord + shellSpace + shellWord + shellSpace + `(?P<v>` + shellWord + `)`)},
	{hints: []string{"add_user", "change_password"}, localize: []string{"add_user", "change_password"}, re: regexp.MustCompile(`\b(?:add_user|change_password)` + shellSpace + shellWord + shellSpace + `(?P<v>` + shellWord + `)`)},
	{hints: []string{"net user"}, localize: []string{"net"}, re: regexp.MustCompile(`(?i)\bnet` + shellSpace + `user` + shellSpace + shellWord + shellSpace + `(?P<v>` + shellWord + `)` + shellSpace + `/add`)},
	{hints: []string{"net use"}, localize: []string{"net"}, re: regexp.MustCompile(`(?i)\bnet` + shellSpace + `use\b[^\n]*?\s/user:\S+` + shellSpace + `(?P<v>[^\s"'/][^\s"']*)`)},
	{hints: []string{"net use"}, localize: []string{"net"}, re: regexp.MustCompile(`(?i)\bnet` + shellSpace + `use` + shellSpace + `(?:\w:|\*)?\s*\\\\\S+` + shellSpace + `(?P<v>[^\s"'/][^\s"']*)` + shellSpace + `/user:`)},
	{hints: []string{"http-basic"}, localize: []string{"http-basic"}, re: regexp.MustCompile(`\bhttp-basic\.\S+` + shellSpace + shellWord + shellSpace + `(?P<v>` + shellWord + `)`)},
	{hints: []string{"--cert", "-e "}, localize: []string{"--cert", "--proxy-cert", "-e"}, re: regexp.MustCompile(`(?:\s|^)(?:-E|--(?:proxy-)?cert)(?:=|` + shellSpace + `)["']?[^\s"':]+:(?P<v>[^\s"']+)`)},
	{hints: []string{"securestring"}, localize: []string{"convertto-securestring"}, re: regexp.MustCompile(`(?i)ConvertTo-SecureString` + shellSpace + `(?:-(?:AsPlainText|Force)` + shellSpace + `)*(?:-String` + shellSpace + `)?(?P<v>` + shellWord + `)`)},
	{hints: []string{"smbclient", "mount", "rpcclient", "lftp", "smb"}, re: regexp.MustCompile(`(?:\s|^)(?:-U|-u|--user)(?:=|` + shellSpace + `)?["']?[\w.\\/-]+[%,](?P<v>[^\s"']+)`)},
	{hints: []string{"auth "}, localize: []string{"auth"}, re: regexp.MustCompile(`(?:redis-cli\b` + shellRest + shellSpace + `|(?m:^)[ \t]*)AUTH` + shellSpace + `(?:\w+` + shellSpace + `)?(?P<v>` + shellWord + `)[ \t]*(?:$|[\r\n|;&>)"'])`)},
}

var (
	// Line-anchored formats dispatched in a single line-by-line pass (scanLineFormats).
	envLineRe       = regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?(?P<k>[A-Z_][A-Z0-9_]*)=(?P<v>[^\s"'$<][^\s"'$]*)[ \t\r]*$`)
	cfg2LineRe      = regexp.MustCompile(`^[ \t]*(?P<k>[A-Za-z_][\w.-]*)[ \t]+(?P<v>"[^"\n]+"|'[^'\n]+'|[^\s"';=:{(\[]\S*?)` + configEnd)
	cfg3LineRe      = regexp.MustCompile(`^[ \t]*(?:[a-z][\w-]*|SetEnv|RequestHeader[ \t]+set|Header[ \t]+set)[ \t]+["']?\$?(?P<k>[A-Za-z_][\w.-]*)["']?[ \t]+(?:\d[ \t]+)?(?P<v>"[^"\n]+"|'[^'\n]+'|[^\s"';=:{(\[]\S*?)` + configEnd)
	yamlTextLineRe  = regexp.MustCompile(`^[ \t]*(?:-[ \t]+)?["']?(?P<k>[\w./-]+)["']?:[ \t]+(?P<v>(?:[^\s"'{\[|>&*!#]|\[REDACTED:)[^\n]*?)(?:[ \t]+#[^\n]*)?[ \t\r]*$`)
	pgpassLineRe    = regexp.MustCompile(`(?:^|["'\s])[\w.*-]+:(?:\d{4,5}|\*):[\w*-]+:[\w*.@-]+:(?P<v>[^\s:"'/]+)["']?[ \t\r]*$`)
	userColonLineRe = regexp.MustCompile(`^[a-z_][\w.@-]*:(?P<v>[^\s:"'/]+)[ \t\r]*$`)
	envSetxLineRe   = regexp.MustCompile(`(?i)^[ \t]*(?:ENV|setx)[ \t]+(?P<k>[\w.-]+)[ \t]+(?P<v>[^\s=][^\n]*?)[ \t\r]*$`)
	aclUserLineRe   = regexp.MustCompile(`(?i)^[ \t]*(?:acl[ \t]+setuser|user)[ \t]+\S+[ \t][^\n]*?[ \t]>(?P<v>\S+)`)
)

var textFormats = []textFormat{
	// XML
	{hints: []string{"</"}, re: regexp.MustCompile(`<(?:[\w.-]+:)?(?P<k>[\w.-]+)(?:\s[^<>]*)?>` + xmlText)},
	{hints: []string{"</"}, re: regexp.MustCompile(`<(?:[\w-]+[:-])?(?:name|key|id|property)(?:\s[^<>]*)?>\s*(?P<k>[^<>]{1,128}?)\s*</[\w:.-]+>\s*<(?:[\w-]+[:-])?(?:value|val|string|data)(?:\s[^<>]*)?>` + xmlText)},
	{hints: []string{"</"}, re: regexp.MustCompile(`<[\w:.-]+\s[^<>]*\b(?:name|key|id|property)\s*=\s*["'](?P<k>[^"'<>]{1,128})["'][^<>]*[^/<>]?>\s*(?:<(?:[\w-]+:)?(?:value|val|string)>)?` + xmlText)},

	// SQL
	{hints: []string{"identified", "password"}, localize: []string{"identified", "password"}, localizePad: 256, lineFilter: func(w string) bool {
		return strings.IndexByte(w, '\'') >= 0
	}, re: regexp.MustCompile(`(?i)\b(?:identified\s+(?:with\s+["'\w]+\s+)?(?:by|as)(?:\s+password)?\s+|password\s*\(\s*|(?:(?:un)?encrypted\s+)?password\s+)[NE]?'(?P<v>(?:[^'\\\n]|''|\\.)+)'`)},
	{hints: []string{"identified"}, localize: []string{"identified"}, localizePad: 256, re: regexp.MustCompile(`(?i)\b(?:user|role|to)\s+(?:if\s+(?:not\s+)?exists\s+)?["'` + "`" + `]?[\w.@%$"'` + "`" + `-]+\s+identified\s+(?:with\s+["'\w]+\s+)?by\s+["]?(?P<v>[^\s"';]+)`)},

	// The arguments of functions: login("app", "hunter2") (getenv("DB_PASSWORD", "hunter2") is scanned in scanQuotedCommaArgs)
	{hints: []string{"auth", "login", "credential"}, localize: []string{"auth", "login", "credential"}, localizePad: 128, lineFilter: func(w string) bool {
		return strings.IndexByte(w, '(') >= 0 && strings.IndexByte(w, ',') >= 0
	}, re: regexp.MustCompile(`(?i)(?:\b(?:login|authenticate|set_?credentials|\w*credentials?)|auth)\s*=?\s*\(\s*[bru]?["'][^"'\n]*["']\s*,\s*[bru]?(?P<v>"[^"\n]+"|'[^'\n]+')\s*\)`)},
	// new PDO(address, user, password), DriverManager.getConnection(url, user, password)
	{hints: []string{"pdo", "mysqli", "connect"}, localize: []string{"pdo", "mysqli", "connect"}, localizePad: 128, lineFilter: func(w string) bool {
		return strings.IndexByte(w, '(') >= 0 && strings.IndexByte(w, ',') >= 0
	}, re: regexp.MustCompile(`(?i)\b(?:PDO|mysqli(?:_connect)?|\w*connect(?:ion)?)\s*\(\s*(?:"[^"\n]*"|'[^'\n]*')\s*,\s*(?:"[^"\n]*"|'[^'\n]*'|\$?\w+)\s*,\s*(?P<v>"[^"\n]+"|'[^'\n]+')`)},
	{hints: []string{"<<\""}, localize: []string{"<<\""}, re: regexp.MustCompile(`(?P<k>[a-z]\w*)\s*,\s*<<"(?P<v>[^"\n]+)">>`)},

	// Quotes that are more than a pair: """x""" and 'it'\''s'
	{hints: []string{`"""`}, re: regexp.MustCompile(`(?P<k>[A-Za-z_][\w.-]*)["']?\s*[:=]\s*"""(?P<v>[^"]+)"""`)},
	{hints: []string{`\''`}, localize: []string{`\''`}, re: regexp.MustCompile(`(?P<k>[A-Za-z_][\w.-]*)=(?P<v>'[^'\n]*'(?:\\''[^'\n]*')+)`)},

	// A default inside a reference: {{ .Values.password | default "hunter2" }}
	{hints: []string{"{{"}, localize: []string{"{{"}, lineFilter: func(line string) bool {
		return strings.ContainsAny(line, ":=") && strings.ContainsAny(line, `"'`)
	}, re: regexp.MustCompile(`(?P<k>[A-Za-z_][\w.-]*)["']?\s*[:=]\s*["']?\{\{-?(?:\s*|[^"'\n{}]*\bdefault[\s(]+)["'](?P<v>[^"'\n]+)["'][^\n{}]*\}\}`)},
	{hints: []string{"$("}, localize: []string{"$("}, re: regexp.MustCompile(`(?P<k>[A-Za-z_][\w.-]*)=["']?\$\((?:echo|printf)(?:[ \t]+-\w+)*[ \t]+(?P<v>` + shellWord + `)[^\n()]*\)`)},
	{hints: []string{"=("}, localize: []string{"=("}, re: regexp.MustCompile(`(?m)(?:^|[\s;])(?P<k>[A-Za-z_]\w*)=\([ \t]*(?P<v>[^()\n]+?)[ \t]*\)`), check: isConfigValue},
	{hints: []string{"${"}, localize: []string{"${"}, lineFilter: func(line string) bool {
		i := strings.Index(line, "${")
		return i > 0 && strings.ContainsAny(line[:i], ":=") && strings.ContainsAny(line[i+2:], "-=")
	}, re: regexp.MustCompile(`(?P<k>[A-Za-z_][\w.-]*)["']?\s*[:=]\s*["']?\$\{\w+:?[-=](?P<v>[^}$\n]+)\}`)},

	// Users of Kafka, PPP, IPsec, SNMP, chpasswd and expect
	{hints: []string{"loginmodule"}, re: regexp.MustCompile(`\buser_[\w.-]+\s*=\s*\\*"(?P<v>[^"\\\n]+)`)},
	{hints: []string{"chap-secrets", "pap-secrets"}, re: regexp.MustCompile(`(?m)^[ \t]*[^\s#]+[ \t]+[^\s#]+[ \t]+(?P<v>"[^"\n]+"|[^\s"#]+)(?:[ \t]+[\d.*/-]+)?[ \t\r]*$`), check: isConfigValue},
	{hints: []string{"createuser"}, localize: []string{"createuser"}, re: regexp.MustCompile(`(?m)^[ \t]*createUser[ \t]+(?:-e[ \t]+\S+[ \t]+)?\S+[ \t]+(?:SHA|MD5)[\w-]*[ \t]+(?P<v>"[^"\n]+"|\S+)`)},
	{hints: []string{"createuser"}, localize: []string{"createuser"}, re: regexp.MustCompile(`(?m)^[ \t]*createUser[ \t][^\n]*[ \t](?:AES|DES)[\w-]*[ \t]+(?P<v>"[^"\n]+"|\S+)`)},
	{hints: []string{"login=", "credentials="}, localize: []string{"login=", "credentials="}, re: regexp.MustCompile(`(?i)\b(?:login|credentials?)=["']?[\w.@\\-]+:(?P<v>[^\s"':]+)`), check: isPassword},
	{hints: []string{"psk"}, localize: []string{"psk"}, re: regexp.MustCompile(`\bPSK\s+(?P<v>"[^"\n]+"|'[^'\n]+'|0[sx]\S+)`)},
	{hints: []string{"community", "com2sec"}, re: regexp.MustCompile(`(?m)^[ \t]*r[ow]community6?[ \t]+(?P<v>[^\s#]+)`), check: func(_, v string) bool { return v != "public" }},
	{hints: []string{"chpasswd"}, re: regexp.MustCompile(`(?m)^[ \t]*(?:-[ \t]+)?["']?[a-z_][\w.-]*:(?P<v>[^\s:"']{4,})["']?[ \t\r]*$`), check: isConfigValue},
	{hints: []string{"expect"}, re: regexp.MustCompile(`\bsend(?:_user)?\s+(?:--\s+)?"(?P<v>[^"\\\n]+)\\+[rn]"`), check: func(_, v string) bool { return looksLikePassword(v) }},

	// Lines with a name, a space and a value.
	{hints: []string{"requirepass", "masterauth", "bindpw", "rootpw", "auth-pass", "auth_pass", "rootbindpw", "sasl_passwd", "ldap_default_authtok"}, re: regexp.MustCompile(`(?im)^[ \t]*(?:requirepass|masterauth|(?:root)?bindpw|rootpw|(?:sentinel[ \t]+)?auth[-_]pass(?:[ \t]+[\w.-]+)?|ldap_default_authtok)[ \t]+(?:--\w+[ \t]+)*["']?(?P<v>[^\s"'#;=-][^\s"'#;]*)`)},
	{hints: []string{"login", "user", "uid"}, localize: []string{"pass", "pwd"}, localizePad: 128, lineFilter: func(w string) bool {
		return containsAnyFoldASCII(w, []string{"login", "user", "uid", "account"})
	}, re: regexp.MustCompile(`(?i)\b(?:login|user|username|uid|account)\s+["']?[^\s"']+["']?\s+(?:password|passwd|pass|pwd)\s+(?:\d\s+)?(?P<v>"[^"\n]+"|'[^'\n]+'|[^\s"']+)`), check: isConfigValue},

	{hints: []string{"authorization"}, localize: []string{"authorization"}, localizePad: 128, re: regexp.MustCompile(`(?i)\bauthorization(?:\\*["'])?(?:\]?\s*(?:=>|[:=])|["']\s*,)\s*(?:\\*["'])?(?P<v>[^\s"'\\,;{}()<>]{8,})(?:[\s"'\\,;})]|$)`), check: isCredential},
}

type formatHintEntry struct {
	hint string
	bit  uint64
}

type formatHintIndex struct {
	pairBits   [1024]uint64
	byPair     map[uint16][]formatHintEntry
	alwaysMask uint64
	allMask    uint64
}

func buildFormatHintIndex(formats []textFormat) formatHintIndex {
	idx := formatHintIndex{byPair: make(map[uint16][]formatHintEntry, 64)}
	for i, f := range formats {
		bit := uint64(1) << i
		idx.allMask |= bit
		if len(f.hints) == 0 {
			idx.alwaysMask |= bit
			continue
		}
		for _, hint := range f.hints {
			if len(hint) < 2 {
				idx.alwaysMask |= bit
				continue
			}
			b0, b1 := hint[0], hint[1]
			if b0 >= 'A' && b0 <= 'Z' {
				b0 += 'a' - 'A'
			}
			if b1 >= 'A' && b1 <= 'Z' {
				b1 += 'a' - 'A'
			}
			pair := uint16(b0)<<8 | uint16(b1)
			idx.pairBits[pair>>6] |= 1 << (pair & 63)
			idx.byPair[pair] = append(idx.byPair[pair], formatHintEntry{hint: hint, bit: bit})
		}
	}
	return idx
}

func (idx *formatHintIndex) matchMask(input string) uint64 {
	mask := idx.alwaysMask
	n := len(input)
	if n < 2 || mask == idx.allMask {
		return mask
	}
	for pos := 0; pos < n-1; pos++ {
		pair := uint16(asciiLowerTable[input[pos]])<<8 | uint16(asciiLowerTable[input[pos+1]])
		if idx.pairBits[pair>>6]&(1<<(pair&63)) == 0 {
			continue
		}
		for _, e := range idx.byPair[pair] {
			if mask&e.bit != 0 {
				continue
			}
			if hasPrefixFoldASCII(input[pos:], e.hint) {
				mask |= e.bit
				if mask == idx.allMask {
					return mask
				}
			}
		}
	}
	return mask
}

var (
	textFormatHints    formatHintIndex
	commandFormatHints formatHintIndex
)

func init() {
	textFormatHints = buildFormatHintIndex(textFormats)
	commandFormatHints = buildFormatHintIndex(commandFormats)
}

// findFormattedSecrets finds secrets in the formats of this file.
func findFormattedSecrets(input string) []rawReplacement {
	repls := matchFormats(textFormats, &textFormatHints, input)
	repls = append(repls, scanLineFormats(input)...)
	repls = append(repls, scanQuotedCommaArgs(input)...)
	repls = append(repls, findCommandSecrets(input)...)
	repls = append(repls, findOpenQuotes(input)...)
	repls = append(repls, findTableCells(input, '|')...)
	repls = append(repls, findTableCells(input, ',')...)
	return mergeReplacements(repls)
}

// findCommandSecrets finds the secrets that depend on their place in a command.
func findCommandSecrets(input string) []rawReplacement {
	repls := matchFormats(commandFormats, &commandFormatHints, input)
	if containsFoldASCII(input, "--from-literal") {
		joined := strings.ReplaceAll(input, "\\\n", "  ") // a command may go on in the next line
		for _, loc := range fromLiteralRe.FindAllStringSubmatchIndex(input, -1) {
			if line := joined[strings.LastIndexByte(joined[:loc[0]], '\n')+1 : loc[0]]; strings.Contains(line, "secret") {
				repls = appendCandidate(repls, input, loc[2], loc[3])
			}
		}
	}
	return append(repls, findPipedSecrets(input)...)
}

func matchFormats(formats []textFormat, hintIdx *formatHintIndex, input string) []rawReplacement {
	var mask uint64
	useMask := len(input) >= 4096
	if useMask {
		mask = hintIdx.matchMask(input)
		if mask == 0 {
			return nil
		}
	}
	var repls []rawReplacement
	for i, f := range formats {
		if useMask && mask&(uint64(1)<<i) == 0 {
			continue
		}
		v := f.re.SubexpIndex("v")
		if v < 0 || (!useMask && !containsAnyFoldASCII(input, f.hints)) {
			continue
		}
		k := f.re.SubexpIndex("k")
		if len(f.localize) > 0 && len(input) > 2048 {
			repls = matchFormatLocalized(repls, f, input, k, v)
			continue
		}
		repls = matchFormatInRange(repls, f, input, 0, len(input), k, v)
	}
	return repls
}

func matchFormatInRange(repls []rawReplacement, f textFormat, input string, rangeStart, rangeEnd, k, v int) []rawReplacement {
	sub := input[rangeStart:rangeEnd]
	for from := 0; from < len(sub); {
		loc := f.re.FindStringSubmatchIndex(sub[from:])
		if loc == nil {
			break
		}
		start, end := rangeStart+from+loc[2*v], rangeStart+from+loc[2*v+1]
		name := ""
		if k >= 0 {
			name = input[rangeStart+from+loc[2*k] : rangeStart+from+loc[2*k+1]]
		}
		// The end of one match can be the beginning of the next.
		next := from + loc[1]
		if loc[2*v] >= 0 && next > from+loc[2*v+1] {
			next = from + loc[2*v+1]
		}
		from = max(next, from+loc[0]+1)
		if start, end = withoutQuotes(input, start, end); k >= 0 && (!isSecretOption(elementKey(name)) || nginxPassRe.MatchString(name)) || isUpstream(name, input[start:end]) || f.check != nil && !f.check(name, input[start:end]) {
			continue
		}
		repls = appendCandidate(repls, input, start, end)
	}
	return repls
}

// matchFormatLocalized runs f only on windows around occurrences of f.localize hints.
func matchFormatLocalized(repls []rawReplacement, f textFormat, input string, k, v int) []rawReplacement {
	var windows [][2]int
	for _, hint := range f.localize {
		for pos := 0; pos < len(input); {
			rel := indexFoldASCII(input[pos:], hint)
			if rel < 0 {
				break
			}
			idx := pos + rel
			var ws, we int
			if f.localizePad > 0 {
				ws = max(0, idx-f.localizePad)
				we = min(len(input), idx+len(hint)+f.localizePad)
			} else {
				ws = strings.LastIndexByte(input[:idx], '\n') + 1
				// Extend backwards over shell line continuations.
				for ws >= 2 && (input[ws-2] == '\\' || ws >= 3 && input[ws-2] == '\r' && input[ws-3] == '\\') {
					ws = strings.LastIndexByte(input[:ws-1], '\n') + 1
				}
				we = len(input)
				if nl := strings.IndexByte(input[idx:], '\n'); nl >= 0 {
					we = idx + nl
				}
				// Extend forwards over shell line continuations.
				for we < len(input) && (we > 0 && input[we-1] == '\\' || we > 1 && input[we-1] == '\r' && input[we-2] == '\\') {
					next := we + 1
					if next >= len(input) {
						we = len(input)
						break
					}
					if nl := strings.IndexByte(input[next:], '\n'); nl >= 0 {
						we = next + nl
					} else {
						we = len(input)
					}
				}
			}
			windows = append(windows, [2]int{ws, we})
			pos = max(idx+len(hint), we)
		}
	}
	if len(windows) == 0 {
		return repls
	}
	if len(windows) > 1 {
		sort.Slice(windows, func(i, j int) bool { return windows[i][0] < windows[j][0] })
		merged := windows[:0]
		for _, w := range windows {
			if n := len(merged); n > 0 && w[0] <= merged[n-1][1] {
				merged[n-1][1] = max(merged[n-1][1], w[1])
			} else {
				merged = append(merged, w)
			}
		}
		windows = merged
	}
	for _, w := range windows {
		if f.lineFilter != nil && !f.lineFilter(input[w[0]:w[1]]) {
			continue
		}
		repls = matchFormatInRange(repls, f, input, w[0], w[1], k, v)
	}
	return repls
}

// scanLineFormats matches the single-line formats (.env, 2-word config, 3-word config, YAML text,
// .pgpass, user:password, ENV/setx, acl setuser) in a single pass over the lines of input.
func scanLineFormats(input string) []rawReplacement {
	hasNewline := strings.IndexByte(input, '\n') >= 0
	hasUserColonHint := containsAnyFoldASCII(input, []string{"secret", "passw", "credential", "auth"})
	hasEnvSetxHint := containsAnyFoldASCII(input, []string{"env ", "arg ", "setx "})
	hasACLUserHint := containsAnyFoldASCII(input, []string{"user ", "setuser"})

	var repls []rawReplacement
	applyMatch := func(lineStart int, line string, re *regexp.Regexp, check func(name, value string) bool) {
		loc := re.FindStringSubmatchIndex(line)
		if loc == nil {
			return
		}
		v := re.SubexpIndex("v")
		k := re.SubexpIndex("k")
		start, end := lineStart+loc[2*v], lineStart+loc[2*v+1]
		name := ""
		if k >= 0 {
			name = input[lineStart+loc[2*k] : lineStart+loc[2*k+1]]
		}
		if start, end = withoutQuotes(input, start, end); k >= 0 && (!isSecretOption(elementKey(name)) || nginxPassRe.MatchString(name)) || isUpstream(name, input[start:end]) || check != nil && !check(name, input[start:end]) {
			return
		}
		repls = appendCandidate(repls, input, start, end)
	}

	n := len(input)
	for pos := 0; pos < n; {
		lineEnd := n
		if nl := strings.IndexByte(input[pos:], '\n'); nl >= 0 {
			lineEnd = pos + nl
		}
		line := input[pos:lineEnd]
		lineStart := pos
		pos = lineEnd + 1

		// Skip leading spaces/tabs.
		lead := 0
		for lead < len(line) && (line[lead] == ' ' || line[lead] == '\t') {
			lead++
		}
		if lead == len(line) {
			continue
		}
		trimmed := line[lead:]
		c0 := trimmed[0]

		// 1. .pgpass (requires at least 4 colons on the line)
		if strings.IndexByte(trimmed, ':') >= 0 && strings.Count(trimmed, ":") >= 4 {
			applyMatch(lineStart, line, pgpassLineRe, nil)
		}

		// 2. user:password at column 0
		if hasUserColonHint && lead == 0 && (c0 >= 'a' && c0 <= 'z' || c0 == '_') {
			if colon := strings.IndexByte(line, ':'); colon > 0 && colon+1 < len(line) && !spaceByteTable[line[colon+1]] {
				applyMatch(lineStart, line, userColonLineRe, isPassword)
			}
		}

		// 3. YAML text line with spaces: ^[\t ]*(?:-[\t ]+)?["']?k["']?:[\t ]+v
		if hasNewline {
			if colon := strings.IndexByte(trimmed, ':'); colon > 0 && colon+1 < len(trimmed) && (trimmed[colon+1] == ' ' || trimmed[colon+1] == '\t') {
				ks := 0
				if c0 == '-' && len(trimmed) > 1 && (trimmed[1] == ' ' || trimmed[1] == '\t') {
					ks = 1
					for ks < colon && (trimmed[ks] == ' ' || trimmed[ks] == '\t') {
						ks++
					}
				}
				ke := colon
				if ks < ke && (trimmed[ks] == '"' || trimmed[ks] == '\'') {
					ks++
				}
				if ks < ke && (trimmed[ke-1] == '"' || trimmed[ke-1] == '\'') {
					ke--
				}
				if ke > ks {
					key := trimmed[ks:ke]
					if hasAnySecretOptionStem(key) && isSecretOption(elementKey(key)) && !nginxPassRe.MatchString(key) {
						applyMatch(lineStart, line, yamlTextLineRe, isYAMLText)
					}
				}
			}
		}

		// 4. .env line: ^[ \t]*(?:export[ \t]+)?([A-Z_][A-Z0-9_]*)=(...)
		if c0 >= 'A' && c0 <= 'Z' || c0 == '_' || strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "export\t") {
			eq := strings.IndexByte(trimmed, '=')
			if eq > 0 {
				ks := 0
				if strings.HasPrefix(trimmed, "export") && len(trimmed) > 6 && (trimmed[6] == ' ' || trimmed[6] == '\t') {
					ks = 6
					for ks < eq && (trimmed[ks] == ' ' || trimmed[ks] == '\t') {
						ks++
					}
				}
				if ks < eq && (trimmed[ks] >= 'A' && trimmed[ks] <= 'Z' || trimmed[ks] == '_') {
					allUpper := true
					for j := ks + 1; j < eq; j++ {
						jc := trimmed[j]
						if !((jc >= 'A' && jc <= 'Z') || (jc >= '0' && jc <= '9') || jc == '_') {
							allUpper = false
							break
						}
					}
					if allUpper {
						key := trimmed[ks:eq]
						if hasAnySecretOptionStem(key) && isSecretOption(elementKey(key)) && !nginxPassRe.MatchString(key) {
							applyMatch(lineStart, line, envLineRe, nil)
						}
					}
				}
			}
		}

		// 5. ENV / setx line
		if hasEnvSetxHint && ((c0 == 'E' || c0 == 'e') && hasPrefixFoldASCII(trimmed, "env") && len(trimmed) > 3 && (trimmed[3] == ' ' || trimmed[3] == '\t') ||
			(c0 == 'S' || c0 == 's') && hasPrefixFoldASCII(trimmed, "setx") && len(trimmed) > 4 && (trimmed[4] == ' ' || trimmed[4] == '\t')) {
			applyMatch(lineStart, line, envSetxLineRe, nil)
		}

		// 6. acl setuser / user ... >password
		if hasACLUserHint && strings.IndexByte(trimmed, '>') >= 0 &&
			((c0 == 'a' || c0 == 'A') && hasPrefixFoldASCII(trimmed, "acl") ||
				(c0 == 'u' || c0 == 'U') && hasPrefixFoldASCII(trimmed, "user")) {
			applyMatch(lineStart, line, aclUserLineRe, nil)
		}

		// 7. 2-word and 3-word config lines (cfg2LineRe and cfg3LineRe)
		if isASCIILetter(c0) || c0 == '_' {
			w0End := 1
			for w0End < len(trimmed) && identByteTable[trimmed[w0End]] {
				w0End++
			}
			if w0End < len(trimmed) && (trimmed[w0End] == ' ' || trimmed[w0End] == '\t') {
				w0 := trimmed[:w0End]
				p := w0End
				for p < len(trimmed) && (trimmed[p] == ' ' || trimmed[p] == '\t') {
					p++
				}
				// cfg2LineRe: k is w0, followed by value not starting with ;=:{([
				if p < len(trimmed) {
					vc := trimmed[p]
					if vc != ';' && vc != '=' && vc != ':' && vc != '{' && vc != '(' && vc != '[' &&
						hasAnySecretOptionStem(w0) && isSecretOption(elementKey(w0)) && !nginxPassRe.MatchString(w0) {
						applyMatch(lineStart, line, cfg2LineRe, isConfigValue)
					}
				}
				// cfg3LineRe: w0 is [a-z][\w-]* | SetEnv | RequestHeader set | Header set
				isCfg3Head := (c0 >= 'a' && c0 <= 'z') || w0 == "SetEnv" || w0 == "RequestHeader" || w0 == "Header"
				if isCfg3Head && p < len(trimmed) {
					if (w0 == "RequestHeader" || w0 == "Header") && strings.HasPrefix(trimmed[p:], "set") && p+3 < len(trimmed) && (trimmed[p+3] == ' ' || trimmed[p+3] == '\t') {
						p += 3
						for p < len(trimmed) && (trimmed[p] == ' ' || trimmed[p] == '\t') {
							p++
						}
					}
					if p < len(trimmed) && (trimmed[p] == '"' || trimmed[p] == '\'') {
						p++
					}
					if p < len(trimmed) && trimmed[p] == '$' {
						p++
					}
					if p < len(trimmed) && (isASCIILetter(trimmed[p]) || trimmed[p] == '_') {
						kStart := p
						p++
						for p < len(trimmed) && identByteTable[trimmed[p]] {
							p++
						}
						k := trimmed[kStart:p]
						if hasAnySecretOptionStem(k) && isSecretOption(elementKey(k)) && !nginxPassRe.MatchString(k) {
							applyMatch(lineStart, line, cfg3LineRe, isConfigValue)
						}
					}
				}
			}
		}
	}
	return repls
}

// scanQuotedCommaArgs matches `["'](?P<k>[\w./-]+)["']\s*,\s*[bru]?(?P<v>"[^"\n]+"|'[^'\n]+')`
// by scanning around ',' instead of running a full-text regex.
func scanQuotedCommaArgs(input string) []rawReplacement {
	if strings.IndexByte(input, ',') < 0 {
		return nil
	}
	var repls []rawReplacement
	n := len(input)
	for pos := 0; pos < n; {
		rel := strings.IndexByte(input[pos:], ',')
		if rel < 0 {
			break
		}
		comma := pos + rel
		pos = comma + 1

		// Walk back across \s* to closing quote of k.
		p := comma
		for p > 0 && spaceByteTable[input[p-1]] {
			p--
		}
		if p == 0 || (input[p-1] != '"' && input[p-1] != '\'') {
			continue
		}
		kEnd := p - 1
		kStart := kEnd
		for kStart > 0 && (identByteTable[input[kStart-1]] || input[kStart-1] == '/') {
			kStart--
		}
		if kStart == kEnd || kStart == 0 || (input[kStart-1] != '"' && input[kStart-1] != '\'') {
			continue
		}
		key := input[kStart:kEnd]
		if !isSecretOption(elementKey(key)) || nginxPassRe.MatchString(key) {
			continue
		}

		// Walk forward from comma+1 across \s*, optional [bru], then quoted value.
		q := comma + 1
		for q < n && spaceByteTable[input[q]] {
			q++
		}
		if q < n && (input[q] == 'b' || input[q] == 'r' || input[q] == 'u') {
			q++
		}
		if q >= n || (input[q] != '"' && input[q] != '\'') {
			continue
		}
		quote := input[q]
		vStart := q + 1
		vEnd := vStart
		for vEnd < n && input[vEnd] != quote && input[vEnd] != '\n' {
			vEnd++
		}
		if vEnd == vStart || vEnd >= n || input[vEnd] != quote {
			continue
		}
		val := input[vStart:vEnd]
		if !isUpstream(key, val) && isArgumentValue(key, val) {
			repls = appendCandidate(repls, input, vStart, vEnd)
		}
		pos = vEnd + 1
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
func findPipedSecrets(input string) []rawReplacement {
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
	if strings.Contains(input, "|") && containsAnyFoldASCII(input, []string{"echo", "printf", "write-output"}) {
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

// findOpenQuotes finds quoted values that span lines, or whose quote is never closed.
func findOpenQuotes(input string) []rawReplacement {
	if strings.IndexByte(input, '\n') < 0 || !strings.ContainsAny(input, ":=") {
		return nil
	}
	var repls []rawReplacement
	n := len(input)
	for sepPos := 0; sepPos < n; sepPos++ {
		c := input[sepPos]
		if c != ':' && c != '=' {
			continue
		}
		afterSep := sepPos + 1
		if c == '=' && afterSep < n && input[afterSep] == '>' {
			afterSep++
		} else if c == ':' && afterSep < n && input[afterSep] == '=' {
			afterSep++
		}
		qPos := afterSep
		for qPos < n && spaceByteTable[input[qPos]] {
			qPos++
		}
		if qPos >= n || (input[qPos] != '"' && input[qPos] != '\'') {
			if afterSep > sepPos+1 {
				sepPos = afterSep - 1
			}
			continue
		}
		start, quote := qPos+1, input[qPos]
		line := strings.TrimRight(lineAt(input, start), "\r")
		if closesQuote(line, quote) || line == "" && start == n {
			if afterSep > sepPos+1 {
				sepPos = afterSep - 1
			}
			continue
		}
		// Walk backwards from sepPos to match ([A-Za-z_][\w.-]*)["']?\]?\s*
		p := sepPos
		for p > 0 && spaceByteTable[input[p-1]] {
			p--
		}
		if p > 0 && input[p-1] == ']' {
			p--
		}
		if p > 0 && (input[p-1] == '"' || input[p-1] == '\'') {
			p--
		}
		kEnd := p
		kStart := kEnd
		for kStart > 0 && identByteTable[input[kStart-1]] {
			kStart--
		}
		for kStart < kEnd && !isASCIILetter(input[kStart]) && input[kStart] != '_' {
			kStart++
		}
		if kStart >= kEnd || !isSecretKey(input[kStart:kEnd]) {
			if afterSep > sepPos+1 {
				sepPos = afterSep - 1
			}
			continue
		}
		// After an odd number of quotes this one ends a text, as in "Enter the password: ".
		before := input[strings.LastIndexByte(input[:qPos], '\n')+1 : qPos]
		if strings.Count(before, string(quote))%2 == 1 {
			continue
		}
		end := start + len(line)
		for i, lines := start+len(line), 0; i < min(n, start+4*maxReferenceLen) && lines < 40; i++ {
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
		if afterSep > sepPos+1 {
			sepPos = afterSep - 1
		}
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
			isRow = inTable && n == width || !inTable && n >= 1 && csvHeaderRe.MatchString(line)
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
	for _, r := range findCommandSecrets(input) {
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
