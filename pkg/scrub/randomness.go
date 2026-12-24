package scrub

import (
	"regexp"
	"strings"
)

// This file tells strings that were generated from names, paths and identifiers.

// letterPairs says how common each pair of letters is in words and identifiers. There is a row for the
// first letter and a digit for the second one: 5 is as common as in random text, and each step up or down
// is a factor of 1.74. It was counted in about 38,000 files of public Terraform, Helm, Kubernetes and
// Ansible repositories.
const letterPairs = "" +
	"15650360502767050668522133" + // a
	"73328111650845610452700030" + // b
	"60518006405610820637400040" + // c
	"73259220702333640552622230" + // d
	"52663430200557253886133420" + // e
	"70216510900530801635500040" + // f
	"51309235701634631663610010" + // g
	"81319000700121720437500030" + // h
	"43765450000558741566040203" + // i
	"43339222322223632282533222" + // j
	"62349431711444331373631111" + // k
	"71158200700722730155610050" + // l
	"84129000600351670142440010" + // m
	"70667571502323630168430020" + // n
	"33550340232568550845754030" + // o
	"70247032500701760856510030" + // p
	"42243222222622332232922222" + // q
	"70639340704354730556442040" + // r
	"40628305603211761168513020" + // s
	"70318306800322640665413050" + // t
	"56456230500757060877000100" + // u
	"81309020800043420010030000" + // v
	"71237117801215820662313000" + // w
	"72546222722432281238232351" + // x
	"53645231511466690676242112" + // y
	"72339222422222732332923323" // z

const (
	// minRandomLen is the length from which a token under a name such as routing_key can count as random,
	// and minUnnamedLen the one without such a name.
	minRandomLen  = 16
	minUnnamedLen = 20
	// maxRandomLen is more than any token has. A longer string is a file.
	maxRandomLen = 256
)

// alphabetRe matches the start of an alphabet, as in the characters that a name may contain.
var alphabetRe = regexp.MustCompile(`(?i)abcdefgh|bcdfghjk|23456789a`)

// randomness returns how much more likely a token is as a random string than as a word, in tenths of a
// bit. Words are made of common pairs of letters, and change between upper case, lower case and digits
// only where one word ends.
func randomness(token string, mixedCase bool) int {
	// The change of class and its absence, for random strings with 62 and with 36 characters.
	differs, same := 16, -11
	if !mixedCase {
		differs, same = 10, -4
	}
	score, last, lastClass := 0, byte(0), 0
	for i := 0; i < len(token); i++ {
		c, class := token[i], 0
		switch {
		case c >= 'a' && c <= 'z':
			class = 1
		case c >= 'A' && c <= 'Z':
			class = 2
			c |= 0x20
		case c >= '0' && c <= '9':
			class = 3
		}
		if class != 0 && lastClass != 0 {
			if class != lastClass {
				score += differs
			} else {
				score += same
			}
			if class != 3 && lastClass != 3 {
				score += 40 - 8*int(letterPairs[int(last-'a')*26+int(c-'a')]-'0')
			}
		}
		last, lastClass = c, class
	}
	return score
}

// looksRandom reports whether a token was probably generated. If its name says that it may be a secret,
// hinted is true and less is enough.
func looksRandom(token string, hinted bool) bool {
	var lower, upper, digits int
	isHex := true
	for i := 0; i < len(token); i++ {
		switch c := token[i]; {
		case c >= '0' && c <= '9':
			digits++
		case isASCIILetter(c):
			if c >= 'a' {
				lower++
			} else {
				upper++
			}
			isHex = isHex && c|0x20 <= 'f'
		default:
			isHex = false
		}
	}
	n := lower + upper + digits
	if n < minRandomLen || len(token) > maxRandomLen || digits == n || uuidRe.MatchString(token) {
		return false
	}
	mixedCase := lower > 0 && upper > 0
	if !mixedCase && n < len(token) || alphabetRe.MatchString(token) {
		return false // without upper case, "-" and "_" stand between words
	}
	score := randomness(token, mixedCase)
	switch {
	case isHex && digits > 0:
		// Most hexadecimal strings are the hashes of files and commits.
		return hinted && n >= 24
	case digits == 0:
		return mixedCase && n >= minUnnamedLen && score > 150
	case mixedCase && hinted:
		return score > 0
	case mixedCase:
		return n >= minUnnamedLen && score > 50
	case hinted:
		return digits >= 2 && score > 50
	}
	return n >= 24 && digits >= 3 && score > 100
}

// randomParts returns the parts of a token that look random: all of it, or else what stands between the
// separators in a longer name, as in backup/prod/kP9vX2mQ7rT4wZ8bN3cY6jH1.
//
// In the path of a URL "/" always is a separator.
func randomParts(token string, hinted, inURL bool) []rawReplacement {
	if !(inURL && strings.Contains(token, "/")) && looksRandom(token, hinted) {
		return []rawReplacement{{start: 0, end: len(token)}}
	}
	var parts []rawReplacement
	for start := 0; start < len(token); {
		end := len(token)
		if i := strings.IndexAny(token[start:], "/+_-"); i >= 0 {
			end = start + i
		}
		if end-start >= minUnnamedLen && end-start < len(token) && len(token) <= maxRandomLen && looksRandom(token[start:end], false) && !isHarmlessToken(token[start:end]) {
			parts = append(parts, rawReplacement{start: start, end: end})
		}
		start = end + 1
	}
	return parts
}
