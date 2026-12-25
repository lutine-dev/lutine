package scrub

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/url"
	"regexp"
	"strings"
)

// This file finds secrets in text that is encoded in base64, such as user_data_base64 or the data of a
// Kubernetes Secret. The encoded text is redacted as a whole.

const (
	// maxEncodedDepth is how often encoded text inside encoded text is decoded.
	maxEncodedDepth = 3
	// maxInflated bounds what compressed text can grow to.
	maxInflated = 1 << 20
)

var (
	// userPasswordRe matches the credentials of basic authentication.
	userPasswordRe = regexp.MustCompile(`^[\w.@+-]{0,64}:[!-~]{3,}$`)
	base64LineRe   = regexp.MustCompile(`[A-Za-z0-9+/_-]{12,}={0,2}`)
	basicRe        = regexp.MustCompile(`(?i)\bbasic\s+$`)
	// percentRe matches the content of a data URL.
	percentRe   = regexp.MustCompile(`data:[\w/;=.+-]*,[^\s"'<>\\]*%[0-9A-Fa-f]{2}[^\s"'<>\\]*`)
	lineBreakRe = regexp.MustCompile(`(?:\\n|\s)+`)
)

// findEncodedSecrets finds the base64 in a text that holds secrets. key is the name of the text.
func findEncodedSecrets(input, key string, rep *Report) []rawReplacement {
	if rep.encoded >= maxEncodedDepth || len(input) < 12 {
		return nil
	}
	var repls []rawReplacement
	check := func(start, end int, text string) bool {
		// Words and paths are valid base64 as well, but decode to no text.
		decoded, ok := decodeBlob(text)
		if !ok {
			return false
		}
		inner := Report{encoded: rep.encoded + 1, known: rep.known}
		if userPasswordRe.MatchString(decoded) && (hintBefore(input, start, end, key) == saysMaybe || basicRe.MatchString(input[max(0, start-8):start])) {
			inner.known.add(decoded[strings.IndexByte(decoded, ':')+1:])
			inner.SecondaryRedactions++
		} else {
			scrubSingleStringDepth("", "", decoded, Options{}, &inner, maxBlobDepth-1)
		}
		if inner.SecondaryRedactions > 0 {
			repls = append(repls, rawReplacement{start: start, end: end})
		}
		return true
	}
	if strings.Contains(input, "%") {
		for _, loc := range percentRe.FindAllStringIndex(input, -1) {
			if decoded, err := url.PathUnescape(input[loc[0]:loc[1]]); err == nil && len(decoded) < loc[1]-loc[0] {
				inner := Report{encoded: rep.encoded + 1, known: rep.known}
				scrubSingleStringDepth("", "", decoded, Options{}, &inner, maxBlobDepth-1)
				if inner.SecondaryRedactions > 0 {
					repls = append(repls, rawReplacement{start: loc[0], end: loc[1]})
				}
			}
		}
	}
	// Scan base64 runs directly (equivalent to base64Re) without regex NFA overhead.
	n := len(input)
	for i := 0; i < n; {
		if !base64ByteTable[input[i]] {
			i++
			continue
		}
		start := i
		p := i + 1
		for p < n && base64ByteTable[input[p]] {
			p++
		}
		if p-start < 12 {
			i = p
			continue
		}
		multiline := false
		for p < n {
			q := p
			if input[q] == '\r' && q+1 < n && input[q+1] == '\n' {
				q += 2
				for q < n && (input[q] == ' ' || input[q] == '\t') {
					q++
				}
			} else if input[q] == '\n' {
				q++
				for q < n && (input[q] == ' ' || input[q] == '\t') {
					q++
				}
			} else if input[q] == '\\' && q+1 < n && input[q+1] == 'n' {
				q += 2
			} else {
				break
			}
			r := q
			for r < n && base64ByteTable[input[r]] {
				r++
			}
			if r == q {
				break
			}
			multiline = true
			p = r
			if r-q < 16 {
				break
			}
		}
		if p < n && input[p] == '=' {
			p++
			if p < n && input[p] == '=' {
				p++
			}
		}
		text := input[start:p]
		i = p
		if !multiline {
			check(start, p, text)
			continue
		}
		if check(start, p, lineBreakRe.ReplaceAllString(text, "")) {
			continue
		}
		for _, line := range base64LineRe.FindAllStringIndex(text, -1) {
			check(start+line[0], start+line[1], text[line[0]:line[1]])
		}
	}
	return mergeReplacements(repls)
}

// decodeBlob returns the text that s encodes in base64, which may be compressed as well.
func decodeBlob(s string) (string, bool) {
	var stackBuf [256]byte
	raw, ok := decodeBase64Into(s, stackBuf[:])
	if !ok {
		return "", false
	}
	if bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		r, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return "", false
		}
		// What can be read of a damaged file still counts.
		raw, _ = io.ReadAll(io.LimitReader(r, maxInflated))
	}
	if len(raw) < 6 {
		return "", false
	}
	if isPrivateKeyDER(raw) {
		return "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----", true
	}
	if !isText(raw) {
		return "", false
	}
	return string(raw), true
}

// isPrivateKeyDER reports whether raw is a private key in PKCS#1, PKCS#8 or SEC 1. They all begin with a
// version number, and certificates and public keys do not.
func isPrivateKeyDER(raw []byte) bool {
	if len(raw) < 40 || raw[0] != 0x30 {
		return false
	}
	header, size := 2, int(raw[1])
	if size >= 0x80 {
		n := size & 0x7f
		if n == 0 || n > 3 || len(raw) < 2+n {
			return false
		}
		size = 0
		for _, b := range raw[2 : 2+n] {
			size = size<<8 | int(b)
		}
		header += n
	}
	return header+size == len(raw) && bytes.HasPrefix(raw[header:], []byte{0x02, 0x01}) && raw[header+2] <= 1
}
