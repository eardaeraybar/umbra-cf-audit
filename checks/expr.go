package checks

import (
	"regexp"
	"slices"
	"strings"
)

// tri is a three-valued truth: no request matches, every request matches, or it depends on the
// request (or the expression could not be judged).
type tri int

const (
	never tri = iota
	depends
	always
)

// exprNode is a rule expression split at its logical operators. Leaves keep their text.
type exprNode struct {
	op   string // "and", "or", "not", "" for a leaf
	kids []*exprNode
	leaf string
}

type exprParser struct {
	s   string
	pos int
}

func (p *exprParser) space() {
	for p.pos < len(p.s) && strings.ContainsRune(" \t\r\n", rune(p.s[p.pos])) {
		p.pos++
	}
}

func wordChar(c byte) bool {
	return c == '_' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// at reports whether an operator starts at the current position, and its length.
func (p *exprParser) at(word, sym string) int {
	r := p.s[p.pos:]
	if strings.HasPrefix(r, sym) {
		return len(sym)
	}
	if len(r) >= len(word) && strings.EqualFold(r[:len(word)], word) &&
		(len(r) == len(word) || !wordChar(r[len(word)])) && (p.pos == 0 || !wordChar(p.s[p.pos-1])) {
		return len(word)
	}
	return 0
}

// quoted returns the end of the string literal starting at i ("..." or r#"..."#), or i.
func (p *exprParser) quoted(i int) int {
	if p.s[i] == 'r' && (i == 0 || !wordChar(p.s[i-1])) {
		j := i + 1
		for j < len(p.s) && p.s[j] == '#' {
			j++
		}
		if j < len(p.s) && p.s[j] == '"' {
			end := `"` + strings.Repeat("#", j-i-1)
			if k := strings.Index(p.s[j+1:], end); k >= 0 {
				return j + 1 + k + len(end)
			}
			return len(p.s)
		}
	}
	if p.s[i] != '"' {
		return i
	}
	for j := i + 1; j < len(p.s); j++ {
		switch p.s[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return len(p.s)
}

// list parses kids joined by one operator; xor is not split (its operands stay one leaf).
func (p *exprParser) list(op, sym string, next func() *exprNode) *exprNode {
	n := &exprNode{op: op, kids: []*exprNode{next()}}
	for {
		p.space()
		if p.pos >= len(p.s) {
			break
		}
		l := p.at(op, sym)
		if l == 0 {
			break
		}
		p.pos += l
		n.kids = append(n.kids, next())
	}
	if len(n.kids) == 1 {
		return n.kids[0]
	}
	return n
}

func (p *exprParser) or() *exprNode  { return p.list("or", "||", p.and) }
func (p *exprParser) and() *exprNode { return p.list("and", "&&", p.unary) }

func (p *exprParser) unary() *exprNode {
	p.space()
	if p.pos >= len(p.s) {
		return &exprNode{}
	}
	if l := p.at("not", "!"); l > 0 {
		p.pos += l
		return &exprNode{op: "not", kids: []*exprNode{p.unary()}}
	}
	if p.s[p.pos] == '(' {
		p.pos++
		n := p.or()
		p.space()
		if p.pos < len(p.s) && p.s[p.pos] == ')' {
			p.pos++
		}
		return n
	}
	start, depth := p.pos, 0
	for p.pos < len(p.s) {
		if e := p.quoted(p.pos); e > p.pos {
			p.pos = e
			continue
		}
		c := p.s[p.pos]
		if depth == 0 && (c == ')' || p.at("and", "&&") > 0 || p.at("or", "||") > 0) {
			break
		}
		switch c {
		case '(', '{', '[':
			depth++
		case ')', '}', ']':
			depth--
		}
		p.pos++
	}
	return &exprNode{leaf: strings.TrimSpace(p.s[start:p.pos])}
}

var xorOp = regexp.MustCompile(`(?i)\bxor\b|\^\^`)

// evalExpr judges an expression. atom decides each leaf; neg tells it that the leaf is negated,
// and it returns the truth of the negated leaf then.
func evalExpr(expr string, atom func(leaf string, neg bool) tri) tri {
	if strings.TrimSpace(expr) == "" {
		return always
	}
	p := &exprParser{s: expr}
	n := p.or()
	p.space()
	if p.pos < len(p.s) || xorOp.MatchString(stringLit.ReplaceAllString(expr, `""`)) {
		return depends
	}
	return n.eval(false, atom)
}

func (n *exprNode) eval(neg bool, atom func(string, bool) tri) tri {
	switch n.op {
	case "not":
		return n.kids[0].eval(!neg, atom)
	case "and", "or":
		out := n.kids[0].eval(neg, atom)
		for _, k := range n.kids[1:] {
			v := k.eval(neg, atom)
			if (n.op == "and") != neg { // a negated "or" is an "and", and the other way round
				out = min(out, v)
			} else {
				out = max(out, v)
			}
		}
		return out
	}
	switch strings.ToLower(n.leaf) {
	case "true":
		return truth(!neg)
	case "false":
		return truth(neg)
	case "":
		return depends
	}
	return atom(n.leaf, neg)
}

func truth(b bool) tri {
	if b {
		return always
	}
	return never
}

var (
	stringLit  = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)
	zoneCmp    = regexp.MustCompile(`(?is)^cf\.zone\.(name|plan)\s*(eq|==|ne|!=|in|contains)\b?\s*(.+)$`)
	zoneAffix  = regexp.MustCompile(`(?is)^(starts_with|ends_with)\s*\(\s*cf\.zone\.name\s*,\s*("(?:[^"\\]|\\.)*")\s*\)$`)
	planByName = map[string]string{"free": "FREE", "pro": "PRO", "business": "BIZ", "enterprise": "ENT"}
)

// zoneMatch tells whether a rule expression matches no request, every request or some requests
// of one zone. Only cf.zone.name and cf.zone.plan are known without a request.
func zoneMatch(expr, zone, plan string) tri {
	zone = strings.ToLower(zone)
	first, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(plan)), " ")
	code := planByName[first]
	return evalExpr(expr, func(leaf string, neg bool) tri {
		if m := zoneAffix.FindStringSubmatch(leaf); m != nil {
			v := strings.ToLower(strings.Trim(m[2], `"`))
			ok := strings.HasPrefix(zone, v)
			if strings.EqualFold(m[1], "ends_with") {
				ok = strings.HasSuffix(zone, v)
			}
			return truth(ok != neg)
		}
		m := zoneCmp.FindStringSubmatch(leaf)
		if m == nil {
			return depends
		}
		have := zone
		if strings.EqualFold(m[1], "plan") {
			if have = strings.ToLower(code); have == "" {
				return depends
			}
		}
		var vals []string
		for _, q := range stringLit.FindAllString(m[3], -1) {
			vals = append(vals, strings.ToLower(strings.Trim(q, `"`)))
		}
		if len(vals) == 0 {
			return depends
		}
		var ok bool
		switch strings.ToLower(m[2]) {
		case "eq", "==":
			ok = have == vals[0]
		case "ne", "!=":
			ok = have != vals[0]
		case "in":
			ok = slices.Contains(vals, have)
		case "contains":
			ok = strings.Contains(have, vals[0])
		}
		return truth(ok != neg)
	})
}

// CoversZone reports whether an account-level rule can apply to a zone.
func CoversZone(expr, zone, plan string) bool { return zoneMatch(expr, zone, plan) != never }

// MatchesAll reports whether a rule applies to all traffic of a zone.
func MatchesAll(expr, zone, plan string) bool { return zoneMatch(expr, zone, plan) == always }

// narrowField lists request fields that restrict a rule to part of a site's visitors or paths.
// ip.src followed by a dot (ip.src.country, ip.src.asnum ...) is not narrow: it names a whole
// country or network.
var (
	narrowField = regexp.MustCompile(`(?i)http\.request\.uri|http\.request\.full_uri|ip\.src(?:[^.\w]|$)|http\.request\.method|http\.user_agent|http\.request\.headers|cf\.bot_management|http\.cookie|cf\.tls_client_auth`)
	negatedOp   = regexp.MustCompile(`(?i)(\bne\b|!=)`)
)

// broadExpr flags expressions that match all or nearly all traffic of a zone: no condition, only
// a hostname, country or network, or only a negated narrow condition ("everything except /x").
func broadExpr(e string) bool {
	return evalExpr(e, func(leaf string, neg bool) tri {
		if !narrowField.MatchString(leaf) {
			return always
		}
		if negatedOp.MatchString(stringLit.ReplaceAllString(leaf, `""`)) {
			neg = !neg
		}
		return truth(neg)
	}) == always
}
