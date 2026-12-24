package scrub

import (
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

// This file finds secrets in the arguments of a command, where only the option before them says what they
// are:
//
//	mysql --password hunter2
//	curl -u app:hunter2 https://example.com
//	["redis-server", "--requirepass", "hunter2"]

// secretOptions are the last words of long options with a secret, besides the names isSecretKey knows.
var secretOptions = map[string]struct{}{
	"pass": {}, "passin": {}, "passout": {}, "storepass": {}, "keypass": {}, "requirepass": {}, "masterauth": {},
	"bearer": {}, "pw": {}, "psk": {}, "authkey": {}, "bindpw": {}, "srcstorepass": {}, "deststorepass": {}, "destkeypass": {},
}

// secretOptionNames are whole names of options with a secret, whose last word says nothing on its own.
var secretOptionNames = map[string]struct{}{
	"auth": {}, "certificate-key": {}, "unseal-key": {}, "admin-secret": {}, "from-token": {}, "join-token": {},
}

// A shortOption is an option that means a secret for some commands only.
type shortOption struct {
	commands   []string       // a name that ends in "*" stands for all the ones that begin like that
	option     *regexp.Regexp // the option up to its value, which may follow without a space
	isUser     bool           // the value is user:password
	attached   bool           // the value never stands in an argument of its own
	afterLogin bool           // the option belongs to the subcommand login
	first      bool           // the option stands before the other arguments
}

var shortOptions = [...]shortOption{
	// The letters before u are options without a value, as in -sSu.
	{commands: []string{"curl"}, option: regexp.MustCompile(`^(?:-[#0-46aBfgGiIjJklLMnNOpqRsSvVZ]*[uU]|--(?:proxy-)?user(?:=|$))`), isUser: true},
	{commands: []string{"sshpass"}, option: regexp.MustCompile(`^-v?p`), first: true},
	// "-p name" asks for the password and opens the database called name.
	{commands: []string{"mysql*", "mariadb*"}, option: regexp.MustCompile(`^-p`), attached: true},
	{commands: []string{"docker", "podman", "nerdctl", "buildah", "skopeo", "helm", "oras", "crane", "az", "oc"}, option: regexp.MustCompile(`^-p=?`), afterLogin: true},
	{commands: []string{"redis-cli"}, option: regexp.MustCompile(`^-a`)},
	{commands: []string{"zip", "unzip", "zipcloak", "sqlcmd", "bcp", "isql", "osql"}, option: regexp.MustCompile(`^-P`)},
	{commands: []string{"7z", "7za", "7zz", "unrar", "rar"}, option: regexp.MustCompile(`^-(?:p|hp)`), attached: true},
	{commands: []string{"cqlsh"}, option: regexp.MustCompile(`^-p`)},
	{commands: []string{"plink", "pscp", "psftp"}, option: regexp.MustCompile(`^-pw`)},
	{commands: []string{"mosquitto_pub", "mosquitto_sub", "mosquitto_rr"}, option: regexp.MustCompile(`^-P`)},
	{commands: []string{"ssh-keygen"}, option: regexp.MustCompile(`^-[NP]`)},
	{commands: []string{"openssl"}, option: regexp.MustCompile(`^-(?:k|K)$`)},
	{commands: []string{"mongo*"}, option: regexp.MustCompile(`^-p`)},
	{commands: []string{"ldap*"}, option: regexp.MustCompile(`^-x?w`)},
}

// belongsTo reports whether o is an option of the command with this name.
func (o *shortOption) belongsTo(name string) bool {
	name = strings.TrimSuffix(name, ".exe")
	for _, command := range o.commands {
		if prefix, ok := strings.CutSuffix(command, "*"); name == command || ok && strings.HasPrefix(name, prefix) && !strings.ContainsAny(name, " \t\r\n:=") {
			return true
		}
	}
	return false
}

// commandPattern matches the names of all the commands in shortOptions.
func commandPattern() string {
	var names []string
	for _, o := range shortOptions {
		for _, command := range o.commands {
			names = append(names, strings.Replace(command, "*", `[\w-]*`, 1))
		}
	}
	return strings.Join(names, "|")
}

var (
	longOptionRe = regexp.MustCompile(`^--?([A-Za-z](?:[\w.-]*\w)?)$`)
	// optionRe and commandRe find options and commands in a text. A line break may be written as \n.
	optionRe  = regexp.MustCompile(`(?:^|[^\w-]|\\[nrt])(--?([A-Za-z](?:[\w.-]*\w)?))`)
	commandRe = regexp.MustCompile(`(?:^|[^\w.-]|\\[nrt])(` + commandPattern() + `)(?:\.exe)?`)
)

// isSecretOption reports whether a long option with this name holds a secret.
func isSecretOption(name string) bool {
	if isSecretKey(name) {
		return true
	}
	tokens := splitKeyTokens(name)
	if len(tokens) == 0 {
		return false
	}
	if _, skip := nonSecretKeyPrefixes[tokens[0]]; skip {
		return false
	}
	_, ok := secretOptions[tokens[len(tokens)-1]]
	_, whole := secretOptionNames[strings.Join(tokens, "-")]
	return ok || whole
}

// isMissingValue reports whether arg can't be the value of the option before it, because it is an option
// itself, or the redirection of a shell.
func isMissingValue(arg string) bool {
	if len(arg) >= 2 && arg[0] == '-' && (arg[1] == '-' && len(arg) > 2 && isASCIILetter(arg[2]) || isASCIILetter(arg[1]) && len(arg) == 2) {
		return true
	}
	return strings.Trim(arg, "<>&") == ""
}

// userPassword returns the span of the password in user:password. If there is no password, the user name
// is the secret, as in "curl -u sk_live_123:".
func userPassword(arg string) (start, end int) {
	colon := 0
	for colon < len(arg) && arg[colon] != ':' {
		colon = max(colon+1, referenceEnd(arg, colon))
	}
	if colon >= len(arg) {
		return 0, 0
	}
	if start, end = withoutQuotes(arg, colon+1, len(arg)); start == end {
		return withoutQuotes(arg, 0, colon)
	}
	return start, end
}

// withoutQuotes returns the span from start to end without the quotes around it, if it has any.
func withoutQuotes(s string, start, end int) (int, int) {
	if quoted, width := quotedEnd(s[start:end], 0); quoted == end-start {
		return start + width, end - width
	}
	return start, end
}

// A commandLine goes through the arguments of a command.
type commandLine struct {
	seen      [len(shortOptions)]bool // whose commands stand in the arguments so far
	login     bool
	isCommand bool   // whether the last argument was one of these commands
	expects   int    // what the next argument is
	name      string // the last option, if it may hold a secret
}

const (
	expectsNothing = iota
	expectsSecret
	expectsUser
	expectsMaybe
)

// next returns the span of the secret in the next argument, which is empty if there is none.
func (c *commandLine) next(arg string) (start, end int) {
	expects := c.expects
	c.expects, c.isCommand = expectsNothing, false
	hasValue := expects != expectsNothing && !isMissingValue(arg)
	if !strings.HasPrefix(arg, "-") {
		name := arg[strings.LastIndexByte(arg, '/')+1:]
		for i := range shortOptions {
			named := shortOptions[i].belongsTo(name)
			c.seen[i] = named || c.seen[i] && (hasValue || !shortOptions[i].first)
			c.isCommand = c.isCommand || named
		}
		c.login = c.login || arg == "login"
	}
	if hasValue && (expects == expectsMaybe && !isWeakSecret(c.name, arg) || expects == expectsSecret && strings.HasPrefix(arg, "id=")) {
		return 0, 0
	}
	if hasValue {
		return secretSpan(arg, 0, expects == expectsUser)
	}
	if m := longOptionRe.FindStringSubmatch(arg); m != nil {
		if isSecretOption(m[1]) {
			c.expects = expectsSecret
			return 0, 0
		}
		if len(m[1]) > 1 && isWeakName(m[1]) {
			c.expects, c.name = expectsMaybe, m[1]
			return 0, 0
		}
	}
	for i, o := range shortOptions {
		if !c.seen[i] || o.afterLogin && !c.login {
			continue
		}
		loc := o.option.FindStringIndex(arg)
		if loc == nil {
			continue
		}
		if loc[1] < len(arg) {
			return secretSpan(arg, loc[1], o.isUser)
		}
		if o.isUser {
			c.expects = expectsUser
		} else if !o.attached {
			c.expects = expectsSecret
		}
		return 0, 0
	}
	return 0, 0
}

// secretSpan returns the span of the secret in the value that begins at pos.
func secretSpan(arg string, pos int, isUser bool) (start, end int) {
	start, end = withoutQuotes(arg, pos, len(arg))
	if isUser {
		start, end = userPassword(arg[pos:])
		start, end = start+pos, end+pos
	}
	if !isSecretKeyValueCandidate("", arg[start:end]) {
		return 0, 0
	}
	return start, end
}

// secretArguments returns the spans of the secrets in a list of arguments, by index. path is the path to
// the list, and line the part of the command before it. If the list has the name of a secret, all of it is
// redacted anyway.
func secretArguments(resource, path string, args []any, line commandLine, opts Options) map[int]rawReplacement {
	if opts.Paranoid || opts.DisableSecondaryScanner || isSecretKey(keyFromContext(resource, path+"[0]")) {
		return nil
	}
	var secrets map[int]rawReplacement
	if len(args) > 1 {
		words := make([]string, len(args))
		for i, arg := range args {
			if isSecretScalar(arg) {
				words[i] = fmt.Sprint(arg)
			}
		}
		secrets = argumentFormats(words)
		// ["DB_PASSWORD", "hunter2"]
		if len(words) == 2 && isSecretKey(words[0]) && !strings.HasPrefix(words[0], "-") && isArgumentValue("", words[1]) && isSecretKeyValueCandidate(words[0], words[1]) {
			return map[int]rawReplacement{1: {end: len(words[1])}}
		}
	}
	for i, arg := range args {
		if !isSecretScalar(arg) {
			line.expects = expectsNothing
			continue
		}
		if start, end := line.next(fmt.Sprint(arg)); end > start {
			if secrets == nil {
				secrets = make(map[int]rawReplacement)
			}
			secrets[i] = rawReplacement{start: start, end: end}
		}
	}
	return secrets
}

// scrubArgument redacts the secret in an argument. The text before it may hold another one.
func scrubArgument(resource, path string, arg any, secret rawReplacement, opts Options, rep *Report, depth int) any {
	if secret.end == 0 {
		return scrubLeafDepth(resource, path, arg, opts, rep, depth)
	}
	text := fmt.Sprint(arg)
	before, _ := scanAndRedactStringSlots(resource, path, text[:secret.start], rep)
	marker, _, _ := redactSecretKeyValue(resource, path, "", text[secret.start:secret.end], rep)
	return before + fmt.Sprint(marker) + text[secret.end:]
}

// scrubArgumentPair is scrubArgument for both sides of a change. The argument at this index may be an
// unrelated one on the other side, so if only one side is a secret, the other is redacted only if it is
// the same.
func scrubArgumentPair(resource, path string, before, after any, bSecret, aSecret rawReplacement, opts Options, rep *Report, depth int) (any, any) {
	same := reflect.DeepEqual(before, after)
	if same && bSecret.end == 0 {
		bSecret = aSecret
	} else if same && aSecret.end == 0 {
		aSecret = bSecret
	}
	bOut := scrubArgument(resource, path, before, bSecret, opts, rep, depth)
	aOut := scrubArgument(resource, path, after, aSecret, opts, rep, depth)
	text, ok := aOut.(string)
	if !ok || same || before == nil {
		return bOut, aOut
	}
	rotated := bSecret.end > 0 && aSecret.end > 0 &&
		fmt.Sprint(before)[bSecret.start:bSecret.end] != fmt.Sprint(after)[aSecret.start:aSecret.end]
	if rotated || bOut == any(text) {
		return bOut, withChangedMarkers(text, true)
	}
	return bOut, aOut
}

// findSecretArguments finds the secrets in the commands of a text, such as a shell script.
func findSecretArguments(input string) []rawReplacement {
	s := argumentScan{input: input, done: make(map[int]bool), budget: 4*len(input) + 1<<16}
	for _, loc := range optionRe.FindAllStringSubmatchIndex(input, -1) {
		name := input[loc[4]:loc[5]]
		isStrong := isSecretOption(name)
		if !isStrong && !isWeakName(name) || isGcloudSecretName(input, loc[4], loc[5]) {
			continue
		}
		start, end := loc[2], loc[3]
		if quote := skipAny(input, end, `\`); quote < len(input) && isQuote(input[quote]) {
			if start == 0 || !isQuote(input[start-1]) {
				continue // the end of the text around the option
			}
			end = quote + 1
		}
		pos := nextArgument(input, start, end)
		if pos < 0 {
			continue
		}
		start, end, _ = argumentAt(input, pos)
		if arg := input[start:end]; !isMissingValue(arg) && !strings.HasPrefix(arg, "id=") && (isStrong || isWeakSecret(name, arg)) {
			if from, to := secretSpan(arg, 0, false); to > from {
				s.repls = append(s.repls, rawReplacement{start: start + from, end: start + to})
			}
		}
	}
	for _, loc := range commandRe.FindAllStringSubmatchIndex(input, -1) {
		if loc[1] < len(input) && isWordByte(input[loc[1]]) || s.done[loc[2]] {
			continue
		}
		s.scan(&commandLine{}, loc[2], true)
	}
	s.findSplitCommands()
	return mergeReplacements(s.repls)
}

// An argumentScan collects the secrets in the commands of a text.
type argumentScan struct {
	input  string
	repls  []rawReplacement
	done   map[int]bool // the commands that were found among the arguments of another one
	budget int          // how much text may be read again for commands inside other ones
}

// scan goes through the arguments from pos to the end of the command.
func (s *argumentScan) scan(line *commandLine, pos int, redact bool) {
	for first := pos; pos >= 0 && (s.budget > 0 || pos < first+maxPairLen); {
		start, end, after := argumentAt(s.input, pos)
		arg := s.input[start:end]
		if from, to := line.next(arg); redact && to > from {
			s.repls = append(s.repls, rawReplacement{start: start + from, end: start + to})
		}
		if line.isCommand {
			s.done[start+strings.LastIndexByte(arg, '/')+1] = true
		}
		// A URL such as x?a=1&b=2 is one argument, although the value of a would end before "&".
		if after == end && after+1 < len(s.input) && strings.IndexByte("&;,", s.input[after]) >= 0 &&
			s.input[after+1] != s.input[after] && !closesText(s.input, after+1) {
			for after < len(s.input) && strings.IndexByte(" \t\r\n", s.input[after]) < 0 {
				after++
			}
		}
		s.budget -= after - pos
		pos = nextArgument(s.input, start, after)
	}
}

// mergeReplacements sorts repls and joins the ones that overlap.
func mergeReplacements(repls []rawReplacement) []rawReplacement {
	sort.Slice(repls, func(i, j int) bool { return repls[i].start < repls[j].start })
	merged := repls[:0]
	for _, r := range repls {
		if n := len(merged); n > 0 && r.start < merged[n-1].end {
			merged[n-1].end = max(merged[n-1].end, r.end)
			continue
		}
		merged = append(merged, r)
	}
	return merged
}

// argumentAt returns the span of the argument that begins at pos, without the quotes around it, and the
// position behind it.
func argumentAt(input string, pos int) (start, end, after int) {
	if end, width := quotedEnd(input, pos); end > 0 && !continuesArgument(input, end) {
		return pos + width, end - width, end
	}
	i := pos
	for i < len(input) {
		if end := referenceEnd(input, i); end > 0 {
			i = end
			continue
		}
		c := input[i]
		if i > pos && (endsValue(input, pos, i) || c == '`' && endsText(input, i)) {
			break
		}
		// A quote in the middle may be an apostrophe, so its text must end on the same line.
		if end, _ := quotedEnd(input, i); end > 0 && (i == pos || !strings.Contains(input[i:end], "\n")) {
			i = end
			continue
		}
		if c == '\\' {
			i = skipAny(input, i, `\`)
			if i < len(input) && (input[i] == '\n' || input[i] == '\r') {
				i-- // the command goes on in the next line
				break
			}
		}
		i = min(i+1, len(input))
	}
	after = i
	if quote := skipAny(input, i, `\`); quote < len(input) && isQuote(input[quote]) {
		after = quote + 1
	}
	return pos, i, after
}

// continuesArgument reports whether the argument goes on behind the quoted text that ends at pos, as in
// "app":"hunter2".
func continuesArgument(input string, pos int) bool {
	if pos >= len(input) {
		return false
	}
	quote := skipAny(input, pos, `\`)
	if quote < len(input) && isQuote(input[quote]) {
		return !endsText(input, pos)
	}
	return isWordByte(input[pos]) || strings.IndexByte("$:@%/=+{", input[pos]) >= 0
}

// nextArgument returns the position of the argument behind the one from start to end, or -1 if the command
// ends there. The arguments may also be the elements of a list in JSON, HCL or YAML.
func nextArgument(input string, start, end int) int {
	pos := skipAny(input, end, " \t")
	for strings.HasPrefix(input[pos:], "\\\n") || strings.HasPrefix(input[pos:], "\\\r\n") {
		pos = skipAny(input, pos+1, " \t\r\n")
	}
	if pos == len(input) {
		return -1
	}
	switch input[pos] {
	case '\r', '\n':
		next := skipAny(input, pos, " \t\r\n")
		line := strings.LastIndexByte(input[:start], '\n') + 1
		if next < len(input) && isListDash(input, next) && strings.Trim(input[line:start], " \t\\\"'") == "-" {
			next = skipAny(input, next+1, " \t")
		} else if next+1 >= len(input) || input[next] != '-' || strings.IndexByte(" \t\r\n", input[next+1]) >= 0 {
			// Only an option can stand on the next line, in the folded text of YAML.
			return -1
		}
		if next == len(input) {
			return -1
		}
		return next
	case ',':
		next := skipAny(input, pos+1, " \t\r\n")
		quote := skipAny(input, next, `\`)
		if end == 0 || !isQuote(input[end-1]) || quote == len(input) || !isQuote(input[quote]) {
			return -1
		}
		return next
	case '|', '&', ';', ')', '#':
		return -1
	}
	if pos == end {
		return -1
	}
	return pos
}

func isQuote(c byte) bool {
	return c == '"' || c == '\''
}

func isWordByte(c byte) bool {
	return isASCIILetter(c) || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.'
}
