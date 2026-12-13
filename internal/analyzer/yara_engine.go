package analyzer

import (
	"bytes"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

// YARA engine: a pure-Go implementation of the YARA subset used by the
// bundled citrs rules (see rules/malware-lite.yar). It exists so the CLI
// stays a single static, CGO-free binary on macOS, Windows, and Linux.
//
// Supported: rule meta (string/int/bool), string literals with
// nocase/ascii/wide, hex strings with ?? wildcards, regex strings
// (RE2 syntax), and conditions built from string identifiers,
// "any/all/N of them", filesize comparisons, uint16/uint32 reads,
// and, or, not, parentheses.
//
// Deliberately NOT supported (rules using these fail to compile with a
// clear error instead of silently passing): PE/ELF/Mach-O module
// conditions, jumps in hex strings, string counts/offsets in
// conditions, external variables. To gain full YARA-X fidelity, implement
// Engine behind the same interface linked against YARA-X (Rust crate
// yara-x via CGO) and swap it in analyzer.go; the bundled rules are
// written within the intersection of both engines.

// Match is one rule hit on one file.
type Match struct {
	Rule    string            `json:"rule"`
	Meta    map[string]string `json:"meta,omitempty"`
	File    string            `json:"file"`
	Strings []string          `json:"strings,omitempty"`
	Offsets []int64           `json:"offsets,omitempty"`
}

type stringDef struct {
	id     string // e.g. "$a"
	lit    []byte // literal bytes (empty for hex/regex)
	hexPat []int  // per-byte value, -1 = wildcard (hex only)
	re     *regexp.Regexp
	nocase bool
	ascii  bool
	wide   bool
}

type ruleDef struct {
	name     string
	meta     map[string]string
	strs     []stringDef
	cond     string // raw condition text, parsed at scan time
	condToks []condTok
}

type condTok struct {
	kind string // id, num, op, lparen, rparen, word, cmp
	val  string
	num  uint64
}

type Engine struct {
	rules []ruleDef
	// Version identifies the loaded rule set (set by updater).
	Version string
	Source  string // "bundled" | "remote:<url>" | "file:<path>"
}

// stripComments removes /* */ block and // line comments outside
// quoted strings (regex literals containing // are out of subset).
func stripComments(src string) string {
	var b strings.Builder
	inStr := false
	esc := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			b.WriteByte(c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '*' {
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				break
			}
			i = i + 2 + end + 1
			b.WriteByte('\n')
			continue
		}
		if c == '/' && i+1 < len(src) && src[i+1] == '/' {
			for i < len(src) && src[i] != '\n' {
				i++
			}
			if i < len(src) {
				b.WriteByte('\n')
			}
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// CompileRules parses YARA source into an Engine.
func CompileRules(src string) (*Engine, error) {
	e := &Engine{}
	rest := stripComments(src)
	for {
		rest = strings.TrimSpace(rest)
		if rest == "" {
			break
		}
		if !strings.HasPrefix(rest, "rule ") && !strings.HasPrefix(rest, "rule\t") && !strings.HasPrefix(rest, "rule\n") {
			return nil, fmt.Errorf("yara: expected 'rule', got %.40q", rest)
		}
		rest = strings.TrimSpace(rest[len("rule"):])
		// rule name
		i := 0
		for i < len(rest) && (rest[i] == '_' || rest[i] >= 'a' && rest[i] <= 'z' || rest[i] >= 'A' && rest[i] <= 'Z' || rest[i] >= '0' && rest[i] <= '9') {
			i++
		}
		if i == 0 {
			return nil, fmt.Errorf("yara: missing rule name")
		}
		name := rest[:i]
		rest = strings.TrimSpace(rest[i:])
		if !strings.HasPrefix(rest, "{") {
			return nil, fmt.Errorf("yara: rule %s: expected '{'", name)
		}
		body, tail, err := extractBlock(rest)
		if err != nil {
			return nil, fmt.Errorf("yara: rule %s: %w", name, err)
		}
		rule, err := parseRuleBody(name, body)
		if err != nil {
			return nil, err
		}
		e.rules = append(e.rules, rule)
		rest = tail
	}
	if len(e.rules) == 0 {
		return nil, fmt.Errorf("yara: no rules parsed")
	}
	return e, nil
}

// extractBlock returns the contents of a {...} block starting at s[0]=='{'
// and the remainder after the matching '}'. Braces inside strings/regex
// are skipped by scanning string literals.
func extractBlock(s string) (string, string, error) {
	depth := 0
	inStr := false
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return s[1:i], s[i+1:], nil
			}
		}
	}
	return "", "", fmt.Errorf("unterminated block")
}

// splitRuleSections cuts a rule body at meta:/strings:/condition:
// markers outside quoted strings. It preserves newlines so downstream
// line-oriented parsers (string definitions) keep working.
func splitRuleSections(body string) map[string]string {
	sections := map[string]string{}
	markers := []string{"meta", "strings", "condition"}
	cur := ""
	var b strings.Builder
	inStr := false
	esc := false
	flush := func() {
		if cur != "" {
			sections[cur] = b.String()
		}
		b.Reset()
	}
	isWord := func(c byte) bool {
		return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if inStr {
			b.WriteByte(c)
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			b.WriteByte(c)
			continue
		}
		// Marker check at word boundaries.
		if i == 0 || !isWord(body[i-1]) {
			matched := ""
			consumed := 0
			for _, m := range markers {
				if strings.HasPrefix(body[i:], m) {
					j := i + len(m)
					for j < len(body) && (body[j] == ' ' || body[j] == '\t') {
						j++
					}
					if j < len(body) && body[j] == ':' && (j+1 >= len(body) || !isWord(body[j+1])) {
						matched = m
						consumed = j + 1 - i
						break
					}
				}
			}
			if matched != "" {
				flush()
				cur = matched
				i += consumed - 1
				b.WriteByte('\n')
				continue
			}
		}
		b.WriteByte(c)
	}
	flush()
	return sections
}

// parseMetaEntries parses `key = value` pairs (value: quoted string,
// number, or bareword) separated by whitespace/newlines/commas.
func parseMetaEntries(text string, out map[string]string) {
	i := 0
	isWord := func(c byte) bool {
		return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
	}
	for i < len(text) {
		for i < len(text) && !isWord(text[i]) {
			i++
		}
		if i >= len(text) {
			return
		}
		j := i
		for j < len(text) && isWord(text[j]) {
			j++
		}
		key := text[i:j]
		k := j
		for k < len(text) && (text[k] == ' ' || text[k] == '\t' || text[k] == '\r' || text[k] == '\n') {
			k++
		}
		if k >= len(text) || text[k] != '=' {
			i = j
			continue
		}
		k++
		for k < len(text) && (text[k] == ' ' || text[k] == '\t') {
			k++
		}
		if k >= len(text) {
			return
		}
		if text[k] == '"' {
			end := k + 1
			var sb strings.Builder
			for end < len(text) {
				if text[end] == '\\' && end+1 < len(text) {
					sb.WriteByte(text[end+1])
					end += 2
					continue
				}
				if text[end] == '"' {
					break
				}
				sb.WriteByte(text[end])
				end++
			}
			out[key] = sb.String()
			i = end + 1
			continue
		}
		end := k
		for end < len(text) && !strings.ContainsRune(" \t\r\n,", rune(text[end])) {
			end++
		}
		out[key] = text[k:end]
		i = end
	}
}

func parseRuleBody(name, body string) (ruleDef, error) {
	r := ruleDef{name: name, meta: map[string]string{}}
	// Split into sections at top-level "meta:", "strings:", "condition:"
	// markers occurring outside string literals (handles both the
	// conventional one-header-per-line layout and compact rules).
	sections := splitRuleSections(body)

	if metaText, ok := sections["meta"]; ok {
		parseMetaEntries(metaText, r.meta)
	}

	if strText, ok := sections["strings"]; ok {
		// Each definition is: $id = <value> [modifiers]
		// Values may be quoted strings, hex {..}, or /regex/.
		for {
			strText = strings.TrimSpace(strText)
			if strText == "" {
				break
			}
			sd, tail, err := parseStringDef(strText)
			if err != nil {
				return r, fmt.Errorf("yara: rule %s: %w", name, err)
			}
			r.strs = append(r.strs, sd)
			strText = tail
		}
	}

	condText, ok := sections["condition"]
	if !ok || strings.TrimSpace(condText) == "" {
		return r, fmt.Errorf("yara: rule %s: missing condition", name)
	}
	toks, err := tokenizeCondition(condText)
	if err != nil {
		return r, fmt.Errorf("yara: rule %s: %w", name, err)
	}
	r.cond = strings.TrimSpace(condText)
	r.condToks = toks
	return r, nil
}

func parseStringDef(s string) (stringDef, string, error) {
	var sd stringDef
	if !strings.HasPrefix(s, "$") {
		return sd, s, fmt.Errorf("expected string identifier, got %.30q", s)
	}
	i := 1
	for i < len(s) && (s[i] == '_' || s[i] >= 'a' && s[i] <= 'z' || s[i] >= 'A' && s[i] <= 'Z' || s[i] >= '0' && s[i] <= '9') {
		i++
	}
	sd.id = s[:i]
	rest := strings.TrimSpace(s[i:])
	if !strings.HasPrefix(rest, "=") {
		return sd, s, fmt.Errorf("string %s: expected '='", sd.id)
	}
	rest = strings.TrimSpace(rest[1:])

	var tail string
	switch {
	case strings.HasPrefix(rest, "\""):
		lit, n, err := scanQuoted(rest)
		if err != nil {
			return sd, s, err
		}
		sd.lit = lit
		rest = rest[n:]
	case strings.HasPrefix(rest, "{"):
		body, t, err := extractBlock(rest)
		if err != nil {
			return sd, s, err
		}
		pat, err := parseHexPattern(body)
		if err != nil {
			return sd, s, fmt.Errorf("string %s: %w", sd.id, err)
		}
		sd.hexPat = pat
		rest = t
	case strings.HasPrefix(rest, "/"):
		pat, n, err := scanRegex(rest)
		if err != nil {
			return sd, s, err
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			return sd, s, fmt.Errorf("string %s: bad regex: %w", sd.id, err)
		}
		sd.re = re
		rest = rest[n:]
	default:
		return sd, s, fmt.Errorf("string %s: unsupported value", sd.id)
	}
	_ = tail

	// Modifiers until end-of-line (or next $def).
	modEnd := len(rest)
	for i := 0; i < len(rest); i++ {
		if rest[i] == '\n' {
			modEnd = i
			break
		}
	}
	mods := rest[:modEnd]
	tail = rest[modEnd:]
	for _, m := range strings.Fields(mods) {
		switch m {
		case "nocase":
			sd.nocase = true
		case "ascii":
			sd.ascii = true
		case "wide":
			sd.wide = true
		case "fullword", "xor", "base64", "base64wide":
			return sd, s, fmt.Errorf("string %s: modifier %q not supported by pure-Go engine", sd.id, m)
		default:
			if strings.HasPrefix(m, "$") {
				// Next definition starts here; rewind.
				idx := strings.Index(rest, m)
				tail = rest[idx:]
				mods = strings.TrimSpace(rest[:idx])
				for _, m2 := range strings.Fields(mods) {
					switch m2 {
					case "nocase":
						sd.nocase = true
					case "ascii":
						sd.ascii = true
					case "wide":
						sd.wide = true
					}
				}
				tail = rest[idx:]
				goto done
			}
			return sd, s, fmt.Errorf("string %s: unknown modifier %q", sd.id, m)
		}
	}
done:
	return sd, tail, nil
}

func scanQuoted(s string) ([]byte, int, error) {
	var out []byte
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if i+1 >= len(s) {
				return nil, 0, fmt.Errorf("dangling escape in string")
			}
			switch s[i+1] {
			case 'n':
				out = append(out, '\n')
				i++
			case 'r':
				out = append(out, '\r')
				i++
			case 't':
				out = append(out, '\t')
				i++
			case '\\':
				out = append(out, '\\')
				i++
			case '"':
				out = append(out, '"')
				i++
			case 'x':
				if i+3 >= len(s) {
					return nil, 0, fmt.Errorf("bad \\x escape")
				}
				v, err := strconv.ParseUint(s[i+2:i+4], 16, 8)
				if err != nil {
					return nil, 0, fmt.Errorf("bad \\x escape")
				}
				out = append(out, byte(v))
				i += 3
			default:
				out = append(out, s[i+1])
				i++
			}
		case '"':
			return out, i + 1, nil
		default:
			out = append(out, s[i])
		}
	}
	return nil, 0, fmt.Errorf("unterminated string")
}

func scanRegex(s string) (string, int, error) {
	// /.../ with \/ escapes; flags (i) handled by caller via nocase.
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '/' {
			pat := s[1:i]
			pat = strings.ReplaceAll(pat, `\/`, "/")
			return pat, i + 1, nil
		}
		if s[i] == '\n' {
			break
		}
	}
	return "", 0, fmt.Errorf("unterminated regex")
}

func parseHexPattern(body string) ([]int, error) {
	var out []int
	for _, tok := range strings.Fields(body) {
		if tok == "??" {
			out = append(out, -1)
			continue
		}
		if strings.HasPrefix(tok, "[") {
			return nil, fmt.Errorf("hex jumps not supported by pure-Go engine")
		}
		v, err := strconv.ParseUint(tok, 16, 8)
		if err != nil {
			return nil, fmt.Errorf("bad hex token %q", tok)
		}
		out = append(out, int(v))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty hex string")
	}
	return out, nil
}

// --- condition tokenizer/parser/evaluator ---

func tokenizeCondition(s string) ([]condTok, error) {
	var toks []condTok
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '(':
			toks = append(toks, condTok{kind: "lparen", val: "("})
			i++
		case c == ')':
			toks = append(toks, condTok{kind: "rparen", val: ")"})
			i++
		case c == '$':
			j := i + 1
			for j < len(s) && (s[j] == '_' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9') {
				j++
			}
			// $-wildcard forms like $a* are not supported.
			toks = append(toks, condTok{kind: "id", val: s[i:j]})
			i = j
		case c >= '0' && c <= '9':
			j := i
			if c == '0' && i+1 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X') {
				j = i + 2
				for j < len(s) && (s[j] >= '0' && s[j] <= '9' || s[j] >= 'a' && s[j] <= 'f' || s[j] >= 'A' && s[j] <= 'F') {
					j++
				}
				raw := s[i:j]
				n, err := parseSizeLiteral(raw)
				if err != nil {
					return nil, err
				}
				toks = append(toks, condTok{kind: "num", val: raw, num: n})
				i = j
				continue
			}
			for j < len(s) && (s[j] >= '0' && s[j] <= '9' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z') {
				// Size suffixes (KB/MB/GB/K/M/G) terminate the number.
				if j > i && (s[j] == 'K' || s[j] == 'M' || s[j] == 'G' || s[j] == 'k' || s[j] == 'm' || s[j] == 'g') {
					j++
					// swallow trailing B of KB/MB/GB
					if j < len(s) && (s[j] == 'B' || s[j] == 'b') {
						j++
					}
					break
				}
				j++
			}
			raw := s[i:j]
			n, err := parseSizeLiteral(raw)
			if err != nil {
				return nil, err
			}
			toks = append(toks, condTok{kind: "num", val: raw, num: n})
			i = j
		case c == '<' || c == '>' || c == '=' || c == '!':
			if i+1 < len(s) && s[i+1] == '=' {
				toks = append(toks, condTok{kind: "cmp", val: s[i : i+2]})
				i += 2
			} else if c == '=' || c == '<' || c == '>' {
				// YARA uses == for equality; single = in conditions is
				// equality too in comparisons like uint16(0) == 0x...;
				// treat bare = as cmp "=".
				if c == '=' {
					toks = append(toks, condTok{kind: "cmp", val: "=="})
				} else {
					toks = append(toks, condTok{kind: "cmp", val: string(c)})
				}
				i++
			} else {
				return nil, fmt.Errorf("unexpected '!' in condition")
			}
		case c == '_':
			j := i
			for j < len(s) && (s[j] == '_' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9') {
				j++
			}
			toks = append(toks, condTok{kind: "word", val: s[i:j]})
			i = j
		default:
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				j := i
				for j < len(s) && (s[j] == '_' || s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' || s[j] >= '0' && s[j] <= '9') {
					j++
				}
				word := s[i:j]
				// 0x-prefixed numbers tokenized as word fallback.
				if strings.HasPrefix(word, "0x") || strings.HasPrefix(word, "0X") {
					n, err := strconv.ParseUint(word[2:], 16, 64)
					if err != nil {
						return nil, fmt.Errorf("bad hex number %q", word)
					}
					toks = append(toks, condTok{kind: "num", val: word, num: n})
				} else {
					toks = append(toks, condTok{kind: "word", val: word})
				}
				i = j
				continue
			}
			return nil, fmt.Errorf("unexpected character %q in condition", c)
		}
	}
	return toks, nil
}

func parseSizeLiteral(raw string) (uint64, error) {
	mult := uint64(1)
	s := raw
	switch {
	case strings.HasSuffix(s, "KB"):
		mult, s = 1024, s[:len(s)-2]
	case strings.HasSuffix(s, "MB"):
		mult, s = 1024*1024, s[:len(s)-2]
	case strings.HasSuffix(s, "GB"):
		mult, s = 1024*1024*1024, s[:len(s)-2]
	case strings.HasSuffix(s, "K"):
		mult, s = 1024, s[:len(s)-1]
	case strings.HasSuffix(s, "M"):
		mult, s = 1024*1024, s[:len(s)-1]
	case strings.HasSuffix(s, "G"):
		mult, s = 1024*1024*1024, s[:len(s)-1]
	case strings.HasSuffix(s, "B"):
		s = s[:len(s)-1]
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		n, err := strconv.ParseUint(s[2:], 16, 64)
		return n * mult, err
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n * mult, err
}

type condCtx struct {
	data    []byte
	matched map[string][]int64 // string id -> offsets (nil/empty if no hit)
	toks    []condTok
	pos     int
	total   int // number of strings defined
}

func (c *condCtx) peek() *condTok {
	if c.pos >= len(c.toks) {
		return nil
	}
	return &c.toks[c.pos]
}

func (c *condCtx) next() *condTok {
	t := c.peek()
	if t != nil {
		c.pos++
	}
	return t
}

func (c *condCtx) parseOr() (bool, error) {
	left, err := c.parseAnd()
	if err != nil {
		return false, err
	}
	for {
		t := c.peek()
		if t == nil || t.kind != "word" || t.val != "or" {
			return left, nil
		}
		c.next()
		right, err := c.parseAnd()
		if err != nil {
			return false, err
		}
		left = left || right
	}
}

func (c *condCtx) parseAnd() (bool, error) {
	left, err := c.parseUnary()
	if err != nil {
		return false, err
	}
	for {
		t := c.peek()
		if t == nil || t.kind != "word" || t.val != "and" {
			return left, nil
		}
		c.next()
		right, err := c.parseUnary()
		if err != nil {
			return false, err
		}
		left = left && right
	}
}

func (c *condCtx) parseUnary() (bool, error) {
	t := c.peek()
	if t != nil && t.kind == "word" && t.val == "not" {
		c.next()
		v, err := c.parseUnary()
		return !v, err
	}
	return c.parseAtom()
}

func (c *condCtx) parseAtom() (bool, error) {
	t := c.next()
	if t == nil {
		return false, fmt.Errorf("unexpected end of condition")
	}
	switch t.kind {
	case "lparen":
		v, err := c.parseOr()
		if err != nil {
			return false, err
		}
		end := c.next()
		if end == nil || end.kind != "rparen" {
			return false, fmt.Errorf("missing ')' in condition")
		}
		return v, nil
	case "id":
		return len(c.matched[t.val]) > 0, nil
	case "num":
		// "N of them"
		next := c.peek()
		if next != nil && next.kind == "word" && next.val == "of" {
			c.next()
			them := c.next()
			if them == nil || them.kind != "word" || them.val != "them" {
				return false, fmt.Errorf("expected 'them' after 'of'")
			}
			return c.countMatched() >= int(t.num), nil
		}
		return false, fmt.Errorf("bare number in condition")
	case "word":
		switch t.val {
		case "any", "all":
			of := c.next()
			if of == nil || of.kind != "word" || of.val != "of" {
				return false, fmt.Errorf("expected 'of' after %q", t.val)
			}
			them := c.next()
			if them == nil || them.kind != "word" || them.val != "them" {
				// "any of ($a, $b)" form not supported.
				return false, fmt.Errorf("expected 'them'; set expressions not supported by pure-Go engine")
			}
			if t.val == "any" {
				return c.countMatched() >= 1, nil
			}
			return c.countMatched() >= c.total && c.total > 0, nil
		case "true":
			return true, nil
		case "false":
			return false, nil
		case "filesize":
			op := c.next()
			if op == nil || op.kind != "cmp" {
				return false, fmt.Errorf("expected comparison after filesize")
			}
			num := c.next()
			if num == nil || num.kind != "num" {
				return false, fmt.Errorf("expected number after filesize comparison")
			}
			return compareUint(uint64(len(c.data)), op.val, num.num), nil
		case "uint16", "uint32", "uint8":
			lp := c.next()
			if lp == nil || lp.kind != "lparen" {
				return false, fmt.Errorf("expected '(' after %s", t.val)
			}
			offTok := c.next()
			if offTok == nil || offTok.kind != "num" {
				return false, fmt.Errorf("expected offset in %s()", t.val)
			}
			rp := c.next()
			if rp == nil || rp.kind != "rparen" {
				return false, fmt.Errorf("expected ')' in %s()", t.val)
			}
			op := c.next()
			if op == nil || op.kind != "cmp" {
				return false, fmt.Errorf("expected comparison after %s()", t.val)
			}
			width := map[string]int{"uint8": 1, "uint16": 2, "uint32": 4}[t.val]
			off := int(offTok.num)
			inBounds := off+width <= len(c.data)
			var v uint64
			if inBounds {
				for i := 0; i < width; i++ {
					v |= uint64(c.data[off+i]) << (8 * i)
				}
			}
			rhs := c.next()
			if rhs != nil && rhs.kind == "word" && rhs.val == "filesize" {
				if !inBounds {
					return false, nil
				}
				return compareUint(v, op.val, uint64(len(c.data))), nil
			}
			if rhs == nil || rhs.kind != "num" {
				return false, fmt.Errorf("expected number in %s comparison", t.val)
			}
			if !inBounds {
				return false, nil
			}
			return compareUint(v, op.val, rhs.num), nil
		default:
			return false, fmt.Errorf("unsupported condition term %q (module conditions like pe./elf. require the YARA-X backend)", t.val)
		}
	}
	return false, fmt.Errorf("unexpected token %q", t.val)
}

func (c *condCtx) countMatched() int {
	n := 0
	for _, offs := range c.matched {
		if len(offs) > 0 {
			n++
		}
	}
	return n
}

func compareUint(a uint64, op string, b uint64) bool {
	switch op {
	case "<":
		return a < b
	case ">":
		return a > b
	case "<=":
		return a <= b
	case ">=":
		return a >= b
	case "==", "=":
		return a == b
	case "!=":
		return a != b
	}
	return false
}

// ScanBytes runs all rules against data attributed to fileLabel.
func (e *Engine) ScanBytes(fileLabel string, data []byte) ([]Match, error) {
	var out []Match
	for _, rule := range e.rules {
		matched := map[string][]int64{}
		for _, sd := range rule.strs {
			offs := matchString(sd, data)
			if len(offs) > 0 {
				matched[sd.id] = offs
			}
		}
		ctx := &condCtx{data: data, matched: matched, toks: rule.condToks, total: len(rule.strs)}
		ok, err := ctx.parseOr()
		if err != nil {
			return nil, fmt.Errorf("yara: rule %s: %w", rule.name, err)
		}
		if ctx.pos < len(ctx.toks) {
			return nil, fmt.Errorf("yara: rule %s: trailing tokens in condition", rule.name)
		}
		if ok {
			m := Match{Rule: rule.name, Meta: rule.meta, File: fileLabel}
			for id, offs := range matched {
				m.Strings = append(m.Strings, id)
				m.Offsets = append(m.Offsets, offs...)
			}
			out = append(out, m)
		}
	}
	return out, nil
}

func matchString(sd stringDef, data []byte) []int64 {
	var offs []int64
	if sd.re != nil {
		re := sd.re
		if sd.nocase {
			// Recompile with (?i) prefix.
			if r2, err := regexp.Compile("(?i)" + sd.re.String()); err == nil {
				re = r2
			}
		}
		for _, loc := range re.FindAllIndex(data, -1) {
			offs = append(offs, int64(loc[0]))
		}
		return offs
	}
	if sd.hexPat != nil {
		for i := 0; i+len(sd.hexPat) <= len(data); i++ {
			ok := true
			for j, want := range sd.hexPat {
				if want >= 0 && data[i+j] != byte(want) {
					ok = false
					break
				}
			}
			if ok {
				offs = append(offs, int64(i))
			}
		}
		return offs
	}
	// Literal: ascii and/or wide encodings.
	encodings := [][]byte{}
	if sd.ascii || !sd.wide {
		encodings = append(encodings, sd.lit)
	}
	if sd.wide {
		encodings = append(encodings, toWide(sd.lit))
	}
	for _, needle := range encodings {
		if len(needle) == 0 {
			continue
		}
		haystack := data
		pat := needle
		if sd.nocase {
			haystack = bytes.ToLower(data)
			pat = bytes.ToLower(needle)
		}
		for start := 0; ; {
			idx := bytes.Index(haystack[start:], pat)
			if idx < 0 {
				break
			}
			offs = append(offs, int64(start+idx))
			start += idx + 1
			if start >= len(haystack) {
				break
			}
		}
	}
	return offs
}

func toWide(b []byte) []byte {
	runes := utf16.Encode([]rune(string(b)))
	out := make([]byte, 0, len(runes)*2)
	for _, r := range runes {
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

// RuleNames lists compiled rule names (for reporting/debug).
func (e *Engine) RuleNames() []string {
	names := make([]string, len(e.rules))
	for i, r := range e.rules {
		names[i] = r.name
	}
	return names
}
