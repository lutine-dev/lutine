package scrub

import (
	"bytes"
	"strings"
)

// Byte classification tables for hot scanning loops.
var (
	tokenByteTable    [256]bool
	wordByteTable     [256]bool
	passwordByteTable [256]bool
	base64ByteTable   [256]bool
	identByteTable    [256]bool // [A-Za-z0-9_.-]
	fieldKeyByteTable [256]bool // [A-Za-z0-9_-]
	spaceByteTable    [256]bool // [\t\n\f\r ]
	optWordDashTable  [256]bool // [A-Za-z0-9_-]
	wordIdentTable    [256]bool // [A-Za-z0-9_]
	mapIdentByteTable [256]bool // [\w./@+-]
	asciiLowerTable   [256]byte
	asciiFreqRank     [256]uint8
)

func init() {
	// Rank ASCII bytes by rarity in typical code/config text (0 = rarest) for SIMD anchor selection.
	for i := 0; i < 256; i++ {
		asciiFreqRank[i] = 1 // non-letters are rare and match exact single byte
	}
	// Very common punctuation/whitespace are slightly less rare than uncommon punctuation.
	for _, c := range []byte(" \t\n\r-_.:/=\"'()[]{}") {
		asciiFreqRank[c] = 3
	}
	// Letters ranked from rarest to most common (need dual lower/upper SIMD cursor, so start at rank 10).
	const letterOrder = "qzjxkvwybgfmpucdlhrsniot ae"
	rank := uint8(10)
	for i := 0; i < len(letterOrder); i++ {
		c := letterOrder[i]
		if c == ' ' {
			continue
		}
		asciiFreqRank[c] = rank
		asciiFreqRank[c-('a'-'A')] = rank
		rank++
	}
	for i := 0; i < 256; i++ {
		c := byte(i)
		asciiLowerTable[i] = c
		if c >= 'A' && c <= 'Z' {
			asciiLowerTable[i] = c + ('a' - 'A')
		}
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isAlnum := isAlpha || isDigit

		wordIdentTable[i] = isAlnum || c == '_'
		fieldKeyByteTable[i] = isAlnum || c == '_' || c == '-'
		optWordDashTable[i] = fieldKeyByteTable[i]
		identByteTable[i] = isAlnum || c == '_' || c == '.' || c == '-'
		wordByteTable[i] = identByteTable[i]
		tokenByteTable[i] = isAlnum || c == '+' || c == '/' || c == '_' || c == '-'
		base64ByteTable[i] = tokenByteTable[i]
		mapIdentByteTable[i] = isAlnum || c == '_' || c == '.' || c == '/' || c == '@' || c == '+' || c == '-'
		spaceByteTable[i] = c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f'
		passwordByteTable[i] = c > ' ' && c < 0x7f && strings.IndexByte("\"'`\\()[]{}<>,;|=:", c) < 0
	}
}

// equalFoldASCII reports whether a equals lowercase ASCII string lowerSub.
func equalFoldASCII(a, lowerSub string) bool {
	if len(a) != len(lowerSub) {
		return false
	}
	for i := 0; i < len(lowerSub); i++ {
		if asciiLowerTable[a[i]] != lowerSub[i] {
			return false
		}
	}
	return true
}

// hasPrefixFoldASCII reports whether s starts with lowercase ASCII string lowerPrefix.
func hasPrefixFoldASCII(s, lowerPrefix string) bool {
	return len(s) >= len(lowerPrefix) && equalFoldASCII(s[:len(lowerPrefix)], lowerPrefix)
}

// hasSuffixFoldASCII reports whether s ends with lowercase ASCII string lowerSuffix.
func hasSuffixFoldASCII(s, lowerSuffix string) bool {
	return len(s) >= len(lowerSuffix) && equalFoldASCII(s[len(s)-len(lowerSuffix):], lowerSuffix)
}

// indexFoldASCII returns the index of the first ASCII case-insensitive occurrence of lowercase ASCII
// needle in s, or -1 if not found. Picks the rarest byte in needle as the SIMD IndexByte anchor.
func indexFoldASCII(s, lowerNeedle string) int {
	n := len(lowerNeedle)
	if n == 0 {
		return 0
	}
	if n > len(s) {
		return -1
	}
	// Pick the rarest byte in lowerNeedle as our SIMD anchor.
	anchor := 0
	bestRank := asciiFreqRank[lowerNeedle[0]]
	for i := 1; i < n; i++ {
		if r := asciiFreqRank[lowerNeedle[i]]; r < bestRank {
			bestRank = r
			anchor = i
			if bestRank <= 1 {
				break
			}
		}
	}
	c0 := lowerNeedle[anchor]
	if c0 < 'a' || c0 > 'z' {
		// Exact single-byte SIMD search on the non-letter anchor.
		limit := len(s) - n + anchor + 1
		for pos := anchor; pos < limit; {
			idx := strings.IndexByte(s[pos:limit], c0)
			if idx < 0 {
				return -1
			}
			start := pos + idx - anchor
			if equalFoldASCII(s[start:start+n], lowerNeedle) {
				return start
			}
			pos = pos + idx + 1
		}
		return -1
	}

	// Letter anchor: maintain dual SIMD cursors for lower and upper case.
	upper0 := c0 - ('a' - 'A')
	limit := len(s) - n + anchor + 1
	lo := strings.IndexByte(s[anchor:limit], c0)
	if lo >= 0 {
		lo += anchor
	}
	hi := strings.IndexByte(s[anchor:limit], upper0)
	if hi >= 0 {
		hi += anchor
	}
	for {
		var hit int
		switch {
		case lo < 0 && hi < 0:
			return -1
		case lo < 0:
			hit = hi
			hi = -2
		case hi < 0:
			hit = lo
			lo = -2
		case lo < hi:
			hit = lo
			lo = -2
		default:
			hit = hi
			hi = -2
		}
		start := hit - anchor
		if equalFoldASCII(s[start:start+n], lowerNeedle) {
			return start
		}
		next := hit + 1
		if next >= limit {
			return -1
		}
		if lo == -2 {
			if idx := strings.IndexByte(s[next:limit], c0); idx >= 0 {
				lo = next + idx
			} else {
				lo = -1
			}
		}
		if hi == -2 {
			if idx := strings.IndexByte(s[next:limit], upper0); idx >= 0 {
				hi = next + idx
			} else {
				hi = -1
			}
		}
	}
}

func containsFoldASCII(s, lowerNeedle string) bool {
	return indexFoldASCII(s, lowerNeedle) >= 0
}

func containsAnyFoldASCII(s string, lowerHints []string) bool {
	if len(lowerHints) == 0 {
		return true
	}
	for _, hint := range lowerHints {
		if indexFoldASCII(s, hint) >= 0 {
			return true
		}
	}
	return false
}

// keyTokens stores the lowercased word tokens of a key without heap allocation for typical ASCII keys.
type keyTokens struct {
	lower [128]byte
	spans [16][2]uint8
	n     int
	extra []string
}

func (kt *keyTokens) parse(key string) {
	kt.n = 0
	kt.extra = nil
	if len(key) == 0 {
		return
	}
	if len(key) > len(kt.lower) {
		kt.extra = splitKeyTokens(key)
		kt.n = len(kt.extra)
		return
	}
	// Fast ASCII tokenization matching splitKeyTokens exactly.
	tokStart := -1
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c >= 0x80 {
			kt.extra = splitKeyTokens(key)
			kt.n = len(kt.extra)
			return
		}
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isUpper && !isDigit {
			if tokStart >= 0 {
				if kt.n == len(kt.spans) {
					kt.extra = splitKeyTokens(key)
					kt.n = len(kt.extra)
					return
				}
				kt.spans[kt.n] = [2]uint8{uint8(tokStart), uint8(i)}
				kt.n++
				tokStart = -1
			}
			continue
		}
		if tokStart >= 0 && isUpper {
			prev := key[i-1]
			prevLower := prev >= 'a' && prev <= 'z'
			prevDigit := prev >= '0' && prev <= '9'
			prevUpper := prev >= 'A' && prev <= 'Z'
			nextIsLower := false
			if i+1 < len(key) {
				nc := key[i+1]
				if nc >= 0x80 {
					kt.extra = splitKeyTokens(key)
					kt.n = len(kt.extra)
					return
				}
				nextIsLower = nc >= 'a' && nc <= 'z'
			}
			if prevLower || prevDigit || (prevUpper && nextIsLower) {
				if kt.n == len(kt.spans) {
					kt.extra = splitKeyTokens(key)
					kt.n = len(kt.extra)
					return
				}
				kt.spans[kt.n] = [2]uint8{uint8(tokStart), uint8(i)}
				kt.n++
				tokStart = i
			}
		} else if tokStart < 0 {
			tokStart = i
		}
		kt.lower[i] = asciiLowerTable[c]
	}
	if tokStart >= 0 {
		if kt.n == len(kt.spans) {
			kt.extra = splitKeyTokens(key)
			kt.n = len(kt.extra)
			return
		}
		kt.spans[kt.n] = [2]uint8{uint8(tokStart), uint8(len(key))}
		kt.n++
	}
}

func (kt *keyTokens) in(m map[string]struct{}, i int) bool {
	if kt.extra != nil {
		_, ok := m[kt.extra[i]]
		return ok
	}
	sp := kt.spans[i]
	_, ok := m[string(kt.lower[sp[0]:sp[1]])]
	return ok
}

func (kt *keyTokens) equal(i int, s string) bool {
	if kt.extra != nil {
		return kt.extra[i] == s
	}
	sp := kt.spans[i]
	return string(kt.lower[sp[0]:sp[1]]) == s
}

func (kt *keyTokens) hasSuffix(i int, suffix string) bool {
	if kt.extra != nil {
		return strings.HasSuffix(kt.extra[i], suffix)
	}
	sp := kt.spans[i]
	b := kt.lower[sp[0]:sp[1]]
	return len(b) >= len(suffix) && string(b[len(b)-len(suffix):]) == suffix
}

func (kt *keyTokens) hasPrefix(i int, prefix string) bool {
	if kt.extra != nil {
		return strings.HasPrefix(kt.extra[i], prefix)
	}
	sp := kt.spans[i]
	b := kt.lower[sp[0]:sp[1]]
	return len(b) >= len(prefix) && string(b[:len(prefix)]) == prefix
}

func (kt *keyTokens) trimRightDigits(i int) []byte {
	if kt.extra != nil {
		return []byte(strings.TrimRight(kt.extra[i], "0123456789"))
	}
	sp := kt.spans[i]
	e := int(sp[1])
	for e > int(sp[0]) && kt.lower[e-1] >= '0' && kt.lower[e-1] <= '9' {
		e--
	}
	return kt.lower[sp[0]:e]
}

func (kt *keyTokens) tokenLen(i int) int {
	if kt.extra != nil {
		return len(kt.extra[i])
	}
	sp := kt.spans[i]
	return int(sp[1] - sp[0])
}

func (kt *keyTokens) isExistingSecret() bool {
	for i := 0; i+1 < kt.n; i++ {
		if kt.equal(i, "existing") && (kt.equal(i+1, "secret") || kt.equal(i+1, "secrets")) {
			return true
		}
	}
	return false
}

func (kt *keyTokens) joinedEquals(sep byte, m map[string]struct{}) bool {
	if kt.extra != nil {
		_, ok := m[strings.Join(kt.extra, string(sep))]
		return ok
	}
	var buf [160]byte
	pos := 0
	for i := 0; i < kt.n; i++ {
		if i > 0 {
			if pos >= len(buf) {
				return false
			}
			buf[pos] = sep
			pos++
		}
		sp := kt.spans[i]
		n := int(sp[1] - sp[0])
		if pos+n > len(buf) {
			return false
		}
		copy(buf[pos:], kt.lower[sp[0]:sp[1]])
		pos += n
	}
	_, ok := m[string(buf[:pos])]
	return ok
}

func (kt *keyTokens) equalSlice(start int, other *keyTokens) bool {
	if kt.n-start != other.n {
		return false
	}
	for i := 0; i < other.n; i++ {
		if kt.extra != nil || other.extra != nil {
			var a, b string
			if kt.extra != nil {
				a = kt.extra[start+i]
			} else {
				sp := kt.spans[start+i]
				a = string(kt.lower[sp[0]:sp[1]])
			}
			if other.extra != nil {
				b = other.extra[i]
			} else {
				sp := other.spans[i]
				b = string(other.lower[sp[0]:sp[1]])
			}
			if a != b {
				return false
			}
		} else {
			spA := kt.spans[start+i]
			spB := other.spans[i]
			if !bytes.Equal(kt.lower[spA[0]:spA[1]], other.lower[spB[0]:spB[1]]) {
				return false
			}
		}
	}
	return true
}

// parseMax parses key tokens up to maxTokens, returning false immediately (with zero heap alloc)
// if key contains more than maxTokens tokens (or exceeds stack buffer with non-matching token count).
func (kt *keyTokens) parseMax(key string, maxTokens int) bool {
	kt.n = 0
	kt.extra = nil
	if len(key) == 0 {
		return true
	}
	if len(key) > len(kt.lower) {
		// Count ASCII tokens first without allocating; only fall back if <= maxTokens.
		tokens := 0
		inTok := false
		for i := 0; i < len(key); i++ {
			c := key[i]
			if c >= 0x80 {
				kt.extra = splitKeyTokens(key)
				kt.n = len(kt.extra)
				return kt.n <= maxTokens
			}
			isLower := c >= 'a' && c <= 'z'
			isUpper := c >= 'A' && c <= 'Z'
			isDigit := c >= '0' && c <= '9'
			if !isLower && !isUpper && !isDigit {
				inTok = false
				continue
			}
			if !inTok {
				tokens++
				if tokens > maxTokens {
					return false
				}
				inTok = true
			} else if isUpper {
				prev := key[i-1]
				prevLower := prev >= 'a' && prev <= 'z'
				prevDigit := prev >= '0' && prev <= '9'
				prevUpper := prev >= 'A' && prev <= 'Z'
				nextIsLower := i+1 < len(key) && key[i+1] >= 'a' && key[i+1] <= 'z'
				if prevLower || prevDigit || (prevUpper && nextIsLower) {
					tokens++
					if tokens > maxTokens {
						return false
					}
				}
			}
		}
		kt.extra = splitKeyTokens(key)
		kt.n = len(kt.extra)
		return kt.n <= maxTokens
	}
	kt.parse(key)
	return kt.n <= maxTokens
}

// hasAnySecretOptionStem reports whether s can possibly match isSecretOption(elementKey(s)).
func hasAnySecretOptionStem(s string) bool {
	return hasAnyInlineSecretStem(s) || containsFoldASCII(s, "bearer")
}

// hasAnyNearbySecretStem reports whether line contains any stem required by namesSecretWord.
func hasAnyNearbySecretStem(s string) bool {
	n := len(s)
	if n < 2 {
		return false
	}
	for i := 0; i < n-1; i++ {
		switch asciiLowerTable[s[i]] {
		case 'p':
			c1 := asciiLowerTable[s[i+1]]
			if c1 == 'w' {
				return true
			}
			if c1 == 'a' && i+2 < n {
				c2 := asciiLowerTable[s[i+2]]
				if c2 == 't' {
					return true
				}
				if c2 == 's' && i+3 < n && asciiLowerTable[s[i+3]] == 's' {
					return true
				}
			}
			if c1 == 's' && i+2 < n && asciiLowerTable[s[i+2]] == 'k' {
				return true
			}
		case 's':
			c1 := asciiLowerTable[s[i+1]]
			if c1 == 'e' && i+5 < n && (equalFoldASCII(s[i+2:i+6], "cret") || equalFoldASCII(s[i+2:i+6], "cure")) {
				return true
			}
		case 't':
			if i+4 < n && equalFoldASCII(s[i+1:i+5], "oken") {
				return true
			}
		case 'k':
			if i+2 < n && asciiLowerTable[s[i+1]] == 'e' && asciiLowerTable[s[i+2]] == 'y' {
				return true
			}
		case 'c':
			c1 := asciiLowerTable[s[i+1]]
			if c1 == 'r' && i+3 < n && asciiLowerTable[s[i+2]] == 'e' && asciiLowerTable[s[i+3]] == 'd' {
				return true
			}
			if c1 == 'o' && i+5 < n && equalFoldASCII(s[i+2:i+6], "okie") {
				return true
			}
		case 'a':
			if i+3 < n && equalFoldASCII(s[i+1:i+4], "uth") {
				return true
			}
		case 'l':
			if i+4 < n && equalFoldASCII(s[i+1:i+5], "ogin") {
				return true
			}
		case 'm':
			if i+7 < n && equalFoldASCII(s[i+1:i+8], "nemonic") {
				return true
			}
		}
	}
	return false
}

// hasAnyInlineSecretStem reports whether s (ASCII) contains any of the required stems in inlineSecretKeyRe.
// Every match of secretName in inlineSecretKeyRe contains at least one of these 13 stems (case-insensitively):
// pass, pw, psk, secret, token, key, cred, pat, auth, salt, cookie, mnemonic, encrypt.
func hasAnyInlineSecretStem(s string) bool {
	n := len(s)
	if n < 2 {
		return false
	}
	for i := 0; i < n-1; i++ {
		switch asciiLowerTable[s[i]] {
		case 'p':
			c1 := asciiLowerTable[s[i+1]]
			if c1 == 'w' {
				return true
			}
			if c1 == 'a' && i+2 < n {
				c2 := asciiLowerTable[s[i+2]]
				if c2 == 't' {
					return true
				}
				if c2 == 's' && i+3 < n && asciiLowerTable[s[i+3]] == 's' {
					return true
				}
			}
			if c1 == 's' && i+2 < n && asciiLowerTable[s[i+2]] == 'k' {
				return true
			}
		case 's':
			c1 := asciiLowerTable[s[i+1]]
			if c1 == 'e' && i+5 < n && equalFoldASCII(s[i+2:i+6], "cret") {
				return true
			}
			if c1 == 'a' && i+3 < n && equalFoldASCII(s[i+2:i+4], "lt") {
				return true
			}
		case 't':
			if i+4 < n && equalFoldASCII(s[i+1:i+5], "oken") {
				return true
			}
		case 'k':
			if i+2 < n && asciiLowerTable[s[i+1]] == 'e' && asciiLowerTable[s[i+2]] == 'y' {
				return true
			}
		case 'c':
			c1 := asciiLowerTable[s[i+1]]
			if c1 == 'r' && i+3 < n && asciiLowerTable[s[i+2]] == 'e' && asciiLowerTable[s[i+3]] == 'd' {
				return true
			}
			if c1 == 'o' && i+5 < n && equalFoldASCII(s[i+2:i+6], "okie") {
				return true
			}
		case 'a':
			if i+3 < n && equalFoldASCII(s[i+1:i+4], "uth") {
				return true
			}
		case 'm':
			if i+7 < n && equalFoldASCII(s[i+1:i+8], "nemonic") {
				return true
			}
		case 'e':
			if i+6 < n && equalFoldASCII(s[i+1:i+7], "ncrypt") {
				return true
			}
		}
	}
	return false
}
