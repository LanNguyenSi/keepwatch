// Package redact removes secrets from text and makes untrusted text safe to
// print.
//
// Evidence in a keepwatch report comes from host output: process command
// lines, file paths, container names. It can carry a token somebody put in a
// command line, and text a local unprivileged user chose. Every string that
// reaches a terminal, a file, a notification or a log goes through Clean:
//
//  1. Redact replaces secrets with [REDACTED] (built-in patterns, plus the
//     patterns of the configuration's redact.patterns).
//  2. Escape turns every control character into a visible escape sequence.
//
// The order matters: redaction runs on the original text, where a secret is
// still in one piece and a multi-line private key block is still a block;
// escaping runs last, so that the text that is shown can no longer hold a
// character that moves the cursor, starts a terminal escape sequence, forges
// a line or flips the direction of the text.
//
// Redaction is best effort. It catches the common shapes listed in
// docs/running.md; it cannot know a secret that has no recognisable shape. Probes
// keep secrets out of evidence in the first place (they never print file
// contents, only fingerprints and counts); this package is the second line.
package redact

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
)

// Replacement is what a redacted secret is replaced with.
const Replacement = "[REDACTED]"

// Bounds for the patterns an operator adds in the configuration.
const (
	// MaxPatterns is the largest number of extra patterns.
	MaxPatterns = 32
	// MaxPatternLen is the longest extra pattern, in bytes.
	MaxPatternLen = 256
	// MaxProgramSize is the largest compiled program, in instructions, of an
	// extra pattern. Matching is linear in the text, but a repeat such as
	// (a|b|c|d|e){1000} compiles to thousands of instructions, and every
	// instruction costs time on every byte of every field that is shown. Real
	// patterns need a few dozen.
	MaxProgramSize = 1000
)

// MaxFieldRunes bounds the text Clean returns for one field. A longer field
// is cut and ends in "...". It keeps a hostile or accidental megabyte out of
// reports and notifications.
const MaxFieldRunes = 2000

// ValidatePattern reports why p cannot be used as an extra redaction pattern:
// empty, too long, not valid RE2 syntax, compiling to a program of more than
// MaxProgramSize instructions, or able to match the empty string (which would
// "redact" every position of every text).
func ValidatePattern(p string) error {
	if p == "" {
		return errors.New("must not be empty")
	}
	if len(p) > MaxPatternLen {
		return fmt.Errorf("is %d bytes long, the limit is %d", len(p), MaxPatternLen)
	}
	// The same steps regexp.Compile takes, to see the size of the program.
	parsed, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return fmt.Errorf("is not a valid regular expression: %v", err)
	}
	prog, err := syntax.Compile(parsed.Simplify())
	if err != nil {
		return fmt.Errorf("is not a valid regular expression: %v", err)
	}
	if n := len(prog.Inst); n > MaxProgramSize {
		return fmt.Errorf("is too complex: it compiles to %d instructions, the limit is %d", n, MaxProgramSize)
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return fmt.Errorf("is not a valid regular expression: %v", err)
	}
	if re.MatchString("") {
		return errors.New("matches the empty string")
	}
	return nil
}

// A rule replaces matches of re with repl (a regexp.Expand template), or, with
// values set, redacts the values that these rules find (replaceValues).
type rule struct {
	re     *regexp.Regexp
	repl   string
	values []valueRule
}

// A valueRule finds a header name, a keyword or a flag together with its
// value. The value starts where the one of the intro groups that took part
// ends, and ends where the match ends, or where the term group starts when that
// group took part (what stands behind a replacement is no part of the value);
// with open set, an unquoted value runs on past the match, see unquotedEnd.
//
// A keyword or flag rule also has end and at (see chained): end finds its name
// or flag at the end of a value, at is re anchored, to match there.
type valueRule struct {
	re    *regexp.Regexp
	intro []int
	term  int
	open  bool
	end   *regexp.Regexp
	at    *regexp.Regexp
}

// chained is a valueRule whose name or flag, as end matches it, can itself be
// the value another name or flag takes ("pwd: pwd: x"): then the value behind
// it is taken too, see behind.
func chained(pattern, end string, open bool, term int, intro ...int) valueRule {
	return valueRule{
		re:    regexp.MustCompile(pattern),
		intro: intro,
		term:  term,
		open:  open,
		end:   regexp.MustCompile(end),
		at:    regexp.MustCompile(`^(?:` + pattern + `)`),
	}
}

// A quoted string: backslash escapes count, and a quote that is never closed
// runs to the end of the text, so a secret is not left because its closing
// quote is missing.
const quotedRe = `"(?:[^"\\]|(?s:\\.))*(?:"|\\?$)|'(?:[^'\\]|(?s:\\.))*(?:'|\\?$)`

// The value of a flag behind white space: a run of quoted strings, backslash
// pairs and characters other than white space and NUL, as a shell joins them
// ("a b"'c d', or the shell form of an apostrophe inside single quotes), that
// does not start with "-". A quote that is never closed
// runs to the end of the text at the start of the value and behind a quoted
// string or a pair; behind other characters (it's) it is one of them.
const (
	closedQuotedRe = `"(?:[^"\\]|(?s:\\.))*"|'(?:[^'\\]|(?s:\\.))*'`
	openQuotedRe   = `"(?:[^"\\]|(?s:\\.))*\\?$|'(?:[^'\\]|(?s:\\.))*\\?$`
	joinedRe       = `(?:(?:` + closedQuotedRe + `|\\[^\x00])+(?:` + openQuotedRe + `)?|[^\s\x00])*`
	spacedValueRe  = `(?:(?:(?:` + quotedRe + `)|\\[^\x00])` + joinedRe + `|[^\s\x00-]` + joinedRe + `)`
)

// What a keyword rule matches behind "name=" or "name:": a quoted string, the
// replacement itself (so redacting twice changes nothing), or the first part
// of an unquoted value. That part ends at a double quote too, so that a keyword
// glued behind one is matched as well; the whole unquoted value ends where
// unquotedEnd says.
const valueRe = quotedRe + `|\[REDACTED\]|[^\s\x00"',;&][^\s\x00",;&]*`

// lineEnd is what may stand directly behind a replacement that a header rule
// wrote, in the escaped text of Clean: the escape of a newline, a carriage
// return or a NUL byte, or the "..." of a cut (also one that cut such an escape
// in two). A header rule takes the replacement alone when one of these follows (the Authorization rules add a few delimiters), so that
// the second pass of Clean leaves the lines behind the header alone. Other text
// glued to a replacement is part of the value.
const lineEnd = `\\[nr]|\\x00|(?:\\(?:x0?)?)?\.\.\.$`

// The separator between the name of an Authorization header, or of a cookie
// header, and its value: the part that stays (group of the name) and the
// escapes of a tab, a NUL byte and, for Authorization, a line end that stand
// there in the second pass of Clean where the first pass saw the control
// character. The escapes are replaced together with the value: a cut through
// one that stayed would be read as a value by the next Clean.
const (
	authSeparator   = `[\s\x00]*[:=][\s\x00]*`
	authEscapes     = `(?:(?:\\[tnr]|\\x00)\s*)*`
	cookieSeparator = `[ \t\x00]*[:=][ \t\x00]*`
	cookieEscapes   = `(?:(?:\\t|\\x00)[ \t]*)*`
)

// authScheme is a scheme word that the token may follow on the next line.
const authScheme = `(?:(?:bearer|basic|digest|token)\s+)?`

// quotedHeader is the rule for an Authorization header that is a quoted
// argument (-H "Authorization: ..."): the value runs to the quote q that
// closes the argument, a line end or a NUL byte. The other kind of quote and
// backslash pairs are part of the value (Digest username="bob", ...), and so
// are parameters behind a scheme word that stand in quotes of the same kind
// without a backslash: such a quote follows "name=" and no space follows it.
// The parameters around them may be unquoted or empty (qop=auth, cnonce="").
// The argument does end at such a quote where "," or white space do not part
// the parameters, where a name holds another character (app.id) and where the
// quoted value starts with white space (docs/okf/limit-known-limits.md).
func quotedHeader(q string) rule {
	char := `(?:[^` + q + `\\\r\n\x00]|\\[^\r\n\x00])`
	first := `(?:[^` + q + `\\\s\x00]|\\[^\r\n\x00])`
	param := `[a-z0-9_*-]+=(?:` + q + `(?:[^` + q + `\\\s\x00][^` + q + `\\\r\n\x00]*)?` + q +
		`|(?:[^` + q + `\\\s\x00,]|\\[^\r\n\x00])*)[ \t,]*`
	return rule{re: regexp.MustCompile(`(?i)(` + q + `[a-z0-9_-]*authorization` + authSeparator + `)` + authEscapes +
		`(?:\[REDACTED\](` + q + `|` + lineEnd + `)` +
		`|[a-z0-9._-]+[ \t]+(?:` + param + `)+` + char + `*` +
		`|` + authScheme + first + char + `*)`),
		repl: "${1}" + Replacement + "${2}"}
}

// tokenStart is what must stand in front of a token or a keyword whose prefix
// is short or common enough to occur inside a longer word or a blob of encoded
// text: a word boundary (zero width, so a character that an earlier match
// ended on is still available to the next one), or a terminal CSI sequence.
// "\x1b[31m" leaves an "m" in front of the token, a letter that a word
// boundary counts as part of a word. The CSI is matched, not asserted (RE2 has
// no lookbehind): it is the first group, and the replacement puts it back
// (the group is empty when the boundary matched). The prefixes of GitHub,
// GitLab and Slack tokens are long and specific, so those patterns take a
// token after any character: "aghp_...", "7ghp_..." and "_ghp_..." are
// tokens too.
const tokenStart = `(?:\b|(` + csi + `))`

// csi is a CSI sequence of a terminal (a color change, a cursor move): ESC [,
// parameter bytes, intermediate bytes and a final byte. Other kinds of escape
// sequence (ESC ( B, ESC c, the 8-bit CSI, a CSI that never ends) are not
// recognised.
const csi = `\x1b\[[0-?]*[ -/]*[@-~]`

// builtin lists the built-in patterns, specific shapes first. All use RE2
// (linear time), none can backtrack.
var builtin = []rule{
	// PEM private key blocks, also a block cut off before its end line.
	{re: regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|\z)`), repl: "[REDACTED private key]"},
	// scheme://user:password@host and scheme://token@host. The user info
	// runs to the last @ before the first /, ? or # (a password can hold an
	// @). No word boundary in front of the scheme: a scheme glued to the
	// text before it ("1https://", "_ssh://") is still the scheme of the URL.
	// The first alternative takes host text that comes between the scheme and
	// the user info and ends in a space or a tab, or in a comma and then a
	// space or a tab ("tcp://host, user:password@host"), when the user info
	// has the form user:password; it comes first, so that a second
	// credential behind the first one ("tcp://u:p@h1, bob:pw@h2") is covered
	// too. A token alone behind such text ("tcp://host, token@host") is not,
	// because it cannot be told from an address in a list of hosts. The
	// second alternative is the user info right behind the scheme. Further
	// addresses of a list are taken by listRule.
	{re: regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)(?:[^\s\x00/?#]*[ \t][ \t]*[^\s\x00/?#]*:[^\s\x00/?#]*@|[^\s\x00/?#]+@)`), repl: "${1}" + Replacement + "@"},
	// An Authorization header as a quoted argument ends at its closing quote.
	quotedHeader(`"`),
	quotedHeader(`'`),
	// the values behind header names, bearer, keywords and flags
	{values: valueRules},
	// a flag and its value as two elements of a quoted array
	{values: arrayRules},
	// AWS access key ids
	{re: regexp.MustCompile(tokenStart + `(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b`), repl: "${1}" + Replacement},
	// GitHub tokens
	{re: regexp.MustCompile(`(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b`), repl: Replacement},
	// GitLab personal access tokens
	{re: regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20,}`), repl: Replacement},
	// API keys of the sk- family (OpenAI, Anthropic: sk-..., sk-proj-..., sk-ant-...)
	{re: regexp.MustCompile(tokenStart + `sk-[A-Za-z0-9_-]{20,}`), repl: "${1}" + Replacement},
	// ntfy access tokens
	{re: regexp.MustCompile(tokenStart + `tk_[A-Za-z0-9]{29,}\b`), repl: "${1}" + Replacement},
	// Slack tokens
	{re: regexp.MustCompile(`xox[abeprs]-[A-Za-z0-9-]{10,}`), repl: Replacement},
	// Google API keys
	{re: regexp.MustCompile(tokenStart + `AIza[0-9A-Za-z_-]{35}`), repl: "${1}" + Replacement},
	// Stripe keys
	{re: regexp.MustCompile(tokenStart + `[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b`), repl: "${1}" + Replacement},
	// JSON web tokens
	{re: regexp.MustCompile(tokenStart + `eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`), repl: "${1}" + Replacement},
}

// listRule takes the further user:password entries of a list of URLs
// ("tcp://h, u:p@h1, v:q@h2"), all in one match. It is not in builtin: it runs
// after everything else, in Clean after the second redaction. Run earlier it
// would take the start of a later secret for user info ("password:s3cr@t"), or
// remove the context that the second redaction needs to hide more, and show
// what is hidden without it. A word with an "@" ("x@y") or a hidden value ("x:[REDACTED]")
// does not end a list and is hidden with it. A list ends before an entry with two gaps (runs of
// spaces or tabs) in front of its user:password and no such word between them
// ("u:p@h1, h2, v:q@h3"), and at "/", "?" or "#"; Clean has escaped NUL bytes and line breaks.
var listRule = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)(?:[^\s\x00/?#]*[ \t][ \t]*[^\s\x00/?#]*(?:@|\[REDACTED\]))*[^\s\x00/?#]*[ \t][ \t]*[^\s\x00/?#]*:[^\s\x00/?#]*@`)

// hideList applies listRule.
func hideList(s string) string {
	return listRule.ReplaceAllString(s, "${1}"+Replacement+"@")
}

// valueRules are matched on the same text, not one after the other: a value
// can run over the header name, keyword or flag of another rule
// ("token=a,pwd: b"), and the value of that one must still be found.
var valueRules = []valueRule{
	// Authorization: Bearer abc, Authorization=ApiKey abc, "authorization":
	// "...": a quoted value, or the rest of the line, whatever the scheme word.
	// The replacement alone is the value when what follows it can follow one
	// that this rule or a quoted header rule wrote.
	{re: regexp.MustCompile(`(?i)` + tokenStart + `(authorization["']?` + authSeparator + `)` + authEscapes +
		`(?:"(?:[^"\\]|(?s:\\.))*"|'(?:[^'\\]|(?s:\\.))*'|\[REDACTED\]([\s\x00"',;)}\]]|\\t|` + lineEnd + `)|` + authScheme + `[^\r\n\x00]+)`),
		intro: []int{2}, term: 3},
	// Cookie and Set-Cookie: the rest of the line
	{re: regexp.MustCompile(`(?i)` + tokenStart + `((?:set-)?cookie2?["']?` + cookieSeparator + `)` + cookieEscapes +
		`(?:\[REDACTED\](` + lineEnd + `)|[^\r\n\x00]+)`),
		intro: []int{2}, term: 3},
	// a bare bearer token
	{re: regexp.MustCompile(`(?i)` + tokenStart + `(bearer\s+)[A-Za-z0-9._~+/=-]{16,}`), intro: []int{2}},
	// name=value and name: value, also in JSON ("name": "value"), when the
	// name ends in a secret word (the word must be followed directly by the
	// separator): "token_file" and "passwordauthentication" do not qualify
	// and are left alone.
	chained(`(?i)((?:`+keywordRe+`)["']?\s*[=:]\s*)(`+valueRe+`)?`,
		`(?i)(?:`+keywordRe+`)`+nameEndRe, true, 0, 1),
	// pass and pwd as a name of their own or as the last word of one
	// (DB_PASS=..., MYSQL_PWD=..., pwd: ...), not as the end of a longer word
	// ("bypass=1")
	chained(`(?i)(`+passRe+`["']?\s*[=:]\s*)(`+valueRe+`)?`,
		`(?i)`+passRe+nameEndRe, true, 0, 1),
	// env-style NAME_KEY=value
	chained(`(?i)(`+nameKeyRe+`["']?\s*=\s*)(`+valueRe+`)?`,
		`(?i)`+nameKeyRe+nameEndRe, true, 0, 1),
	// --password hunter2, -token abc: a quoted value with its spaces and what
	// is joined to it (spacedValueRe), not starting with "-". Behind a NUL
	// byte, as in a command line read from /proc, the value is the whole
	// argument, up to the next NUL, and for the password and passphrase flags
	// it may start with "-". A quote around the flag ("--token" x) is allowed.
	// A flag starts at the beginning of the text or after any character that
	// cannot be part of a word (space, NUL, quote, "=", "(", "[", ",", ...):
	// inside a word such as "prohibit-password" or "without-password" the
	// "-password" is no flag and the next word is no value. Only a letter,
	// digit, "_" or "-" in front keeps a match from starting, so a real flag
	// behind any other separator stays redacted. The replacement alone is the
	// value before what the second pass of Clean can find behind one.
	chained(`(?i)(`+flagStartRe+`)(`+flagDashRe+`)(?:`+
		`((?:`+passwordFlagWords+`)["']?[\s\x00]*\x00)[^\x00]+`+
		`|((?:`+otherFlagWords+`)["']?[\s\x00]*\x00)[^\x00-][^\x00]*`+
		`|((?:`+passwordFlagWords+`|`+otherFlagWords+`)["']?\s+)(?:\[REDACTED\](\\t|`+lineEnd+`)|`+spacedValueRe+`))`,
		`(?i)`+flagStartRe+flagDashRe+`(?:`+passwordFlagWords+`|`+otherFlagWords+`)["']?\s*$`,
		false, 6, 3, 4, 5),
}

// arrayRules are matched on the text that the value rules have left, not
// together with them: they only take more, so nothing those rules hide is
// shown because of them, and a value that those rules took in part is taken
// whole.
var arrayRules = []valueRule{arrayFlag(`"`), arrayFlag(`'`)}

// arrayFlag is the rule for a flag and its value as two elements of a quoted
// array (["mysql","--password","x"], an exec-form command) whose value stands
// in quotes q: the quote that closes the flag, a comma, with white space and
// line breaks around it, and the quote that opens the value. The value is what
// stands between its quotes, so quotes and commas stay; a value that is never
// closed runs to the end of the text. As behind a NUL byte, the value of a
// password or passphrase flag may start with "-", that of another flag may
// not. The replacement alone is the value when the "..." of a cut follows it,
// or the next Clean would take the cut mark with it.
func arrayFlag(q string) valueRule {
	char := `(?:[^` + q + `\\]|(?s:\\.))`
	first := `(?:[^` + q + `\\-]|(?s:\\.))`
	sep := `["']\s*,\s*` + q
	return chained(`(?i)`+flagStartRe+flagDashRe+`(?:`+
		`((?:`+passwordFlagWords+`|`+otherFlagWords+`)`+sep+`)\[REDACTED\](\.\.\.$)`+
		`|((?:`+passwordFlagWords+`)`+sep+`)`+char+`+(?:\\$)?`+
		`|((?:`+otherFlagWords+`)`+sep+`)`+first+char+`*(?:\\$)?)`,
		`(?i)`+flagStartRe+flagDashRe+`(?:`+passwordFlagWords+`|`+otherFlagWords+`)$`,
		false, 2, 1, 3, 4)
}

// The names of the rules for pass, NAME_KEY and flags. The pattern that
// matches a name with its value and the one that finds the name at the end of a
// value (see chained) are built from these, so both always know the same names.
const (
	// pass or pwd, on its own or behind a separator.
	passRe = `(?:^|[^a-z0-9]|` + csi + `)(?:pass|pwd)`
	// NAME_KEY, env style.
	nameKeyRe = `(?:^|[^a-z0-9])[a-z0-9]+[_-]key`
	// What may stand in front of a flag, its dashes and the words in front of
	// the secret one, and the words of the flags: those of passwords may take
	// a value that starts with "-".
	flagStartRe       = `(?:^|[^a-z0-9_-]|` + csi + `)`
	flagDashRe        = `-[a-z0-9-]*`
	passwordFlagWords = `password|passwd|passphrase`
	otherFlagWords    = `secret|token|api-?key`
)

// nameEndRe is what may stand behind a name at the end of a value: nothing, the
// separator, or the separator and the start of a quoted value that the unquoted
// value around it ended in (token: password="two words").
const nameEndRe = `["']?(?:[=:](?:"(?:[^"\\]|(?s:\\.))*\\?|'(?:[^'\\]|(?s:\\.))*\\?)?)?$`

// keywordRe lists the words a name ends in when its value is a secret.
const keywordRe = `password|passwd|passphrase|secret|(?:secret|auth|signing|encryption|master)[_-]?key|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?`

// Redactor removes secrets from text. The zero value is not usable; use New
// or Default. A Redactor is immutable and safe for concurrent use.
type Redactor struct {
	extra []*regexp.Regexp
}

var defaultRedactor = &Redactor{}

// Default returns a Redactor with the built-in patterns only.
func Default() *Redactor { return defaultRedactor }

// New returns a Redactor with the built-in patterns and the given extra
// patterns. Each extra pattern must pass ValidatePattern, and there may be at
// most MaxPatterns of them. An extra pattern with a capturing group redacts
// only the text of its first group; without one it redacts the whole match.
// Text that already is "[REDACTED]" is left as it is; see replaceExtra for
// the patterns whose later passes can still take more text.
func New(extra []string) (*Redactor, error) {
	if len(extra) > MaxPatterns {
		return nil, fmt.Errorf("%d redaction patterns, the limit is %d", len(extra), MaxPatterns)
	}
	r := &Redactor{}
	for i, p := range extra {
		if err := ValidatePattern(p); err != nil {
			return nil, fmt.Errorf("redaction pattern %d %v", i+1, err)
		}
		r.extra = append(r.extra, regexp.MustCompile(p))
	}
	return r, nil
}

// Redact replaces secrets in s with [REDACTED]. It leaves every other
// character alone, control characters included: use Clean for text that is
// going to be shown.
func (r *Redactor) Redact(s string) string {
	return hideList(r.redact(s))
}

// redact is Redact without listRule.
func (r *Redactor) redact(s string) string {
	for _, b := range builtin {
		if b.values != nil {
			s = replaceValues(b.values, s)
		} else {
			s = b.re.ReplaceAllString(s, b.repl)
		}
	}
	for _, re := range r.extra {
		s = replaceExtra(re, s)
	}
	return s
}

// A value is a part of the text that a value rule replaces; an open one can run
// on to unquotedEnd.
type value struct {
	from, to int
	open     bool
}

// values appends the values of the match m of r, which was made at offset at of
// the text.
func (r valueRule) values(out []value, m []int, at int) []value {
	to := m[1]
	if r.term > 0 && m[2*r.term] >= 0 {
		to = m[2*r.term]
	}
	for _, g := range r.intro {
		if from := m[2*g+1]; from >= 0 {
			out = append(out, value{at + from, at + to, r.open})
		}
	}
	return out
}

// A comma, alone or with the last element of a compact array behind it: a
// quoted element that does not start with "-" and the closing brackets; a cut
// of Clean may end it anywhere. More text glued behind the comma, such as
// further elements, stays part of the value.
var separatorValueRe = regexp.MustCompile(`^,(?:(?:"(?:[^"\\-]|(?s:\\.))(?:[^"\\]|(?s:\\.))*(?:"|\\?$)|'(?:[^'\\-]|(?s:\\.))(?:[^'\\]|(?s:\\.))*(?:'|\\?$))[\]})]*,?)?(?:\.\.\.)?$`)

// separatesElements reports whether the value v is the comma of a quoted
// array with white space in front of it ("--password" , "x"), which the rule
// for a flag behind white space takes for the value of the flag. It is then
// left in place, or the array rule, which runs later, would not find the
// element behind it. head is the text in front of the value.
func separatesElements(head, v string) bool {
	if !separatorValueRe.MatchString(v) {
		return false
	}
	head = strings.TrimRight(head, " \t\n\f\r")
	return strings.HasSuffix(head, `"`) || strings.HasSuffix(head, "'")
}

// replaceValues replaces the values that the rules find with Replacement. A
// keyword inside a value can begin a value that runs further than the value
// around it, so every value found extends the replaced text.
func replaceValues(rules []valueRule, s string) string {
	var values []value
	for _, r := range rules {
		for _, m := range r.re.FindAllStringSubmatchIndex(s, -1) {
			values = r.values(values, m, 0)
		}
	}
	slices.SortFunc(values, func(a, b value) int { return cmp.Compare(a.from, b.from) })
	var sb strings.Builder
	last := 0 // the end of the text replaced so far
	for _, v := range values {
		from, to := v.from, v.to
		// An open value that begins inside the replaced text and reaches its
		// end goes on from there; one that ends inside is not scanned again,
		// which keeps the time linear.
		if v.open && to >= last && !matchedWhole(s[from:]) {
			to = unquotedEnd(s, max(from, last), from)
		}
		if to <= last || to == from {
			continue
		}
		// What is taken can ask for the value behind it, and that one again. A
		// comma that only parts two elements of an array stays, but what it
		// asks for is still taken.
		keep := from >= last && separatesElements(s[:from], s[from:to])
		for more := true; more; {
			if !keep {
				if from >= last {
					sb.WriteString(s[last:from])
					sb.WriteString(Replacement)
				}
				last = to
			}
			keep = false
			from, to, more = behind(rules, s, from, to)
		}
	}
	sb.WriteString(s[last:])
	return sb.String()
}

// behind looks for a name or a flag at the end of the value s[from:to] and
// returns the value it has behind it, if there is one that ends further into s.
func behind(rules []valueRule, s string, from, to int) (int, int, bool) {
	for _, r := range rules {
		if r.end == nil {
			continue
		}
		e := r.end.FindStringIndex(s[from:to])
		if e == nil {
			continue
		}
		at := from + e[0]
		m := r.at.FindStringSubmatchIndex(s[at:])
		if m == nil {
			continue
		}
		for _, v := range r.values(nil, m, at) {
			// The closing quote of a quoted value opens no value of its own
			// ("Enter password:").
			if v.from < to && matchedWhole(s[from:]) {
				continue
			}
			if v.open && !matchedWhole(s[v.from:]) {
				v.to = unquotedEnd(s, v.from, v.from)
			}
			if v.to > to {
				return v.from, v.to, true
			}
		}
	}
	return 0, 0, false
}

// matchedWhole reports whether a value is one that valueRe matches to its end:
// a quoted value or the replacement.
func matchedWhole(v string) bool {
	return strings.HasPrefix(v, `"`) || strings.HasPrefix(v, "'") || strings.HasPrefix(v, Replacement)
}

// unquotedEnd returns where the unquoted value that begins at from ends,
// looking from i on: at white space, a NUL byte or the end of s, at a ",", ";"
// or "&" that a further "name=" follows ("token=abc&x=1"), and, behind at least
// one byte of the value, at a "," that a quoted name and a colon follow
// (compact JSON). Such a character without one is part of the value, as a quote
// is.
func unquotedEnd(s string, i, from int) int {
	for j := i; j < len(s); j++ {
		switch s[j] {
		case ' ', '\t', '\n', '\f', '\r', 0:
			return j
		case ',':
			if j > from && quotedNameFollows(s[j+1:]) {
				return j
			}
			fallthrough
		case ';', '&':
			if nameFollows(s[j+1:], j == from) {
				return j
			}
		}
	}
	return len(s)
}

// nameFollows reports whether s starts with "name=". atStart says that the
// value would be empty: then a name that runs into the "..." of a cut of Clean
// counts too, or the next Clean would take the cut name for a value.
func nameFollows(s string, atStart bool) bool {
	n := nameLen(s)
	if n > 0 && n < len(s) && s[n] == '=' {
		return true
	}
	return atStart && n == len(s) && strings.HasSuffix(s, "...")
}

// quotedNameFollows reports whether s starts with "\"name\":".
func quotedNameFollows(s string) bool {
	if !strings.HasPrefix(s, `"`) {
		return false
	}
	n := 1 + nameLen(s[1:])
	return n > 1 && strings.HasPrefix(s[n:], `":`)
}

// nameLen returns the number of bytes of s that can belong to a name.
func nameLen(s string) int {
	n := 0
	for n < len(s) && isNameByte(s[n]) {
		n++
	}
	return n
}

func isNameByte(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' ||
		c == '_' || c == '.' || c == '-' || c == '[' || c == ']'
}

// replaceExtra replaces the first capturing group of each match of re, or the
// whole match when re has no group (or the group did not take part). An empty
// match is left alone.
//
// Text that already is the replacement stays as it is: a pattern that can
// match inside "[REDACTED]" ("E", "D\]") would otherwise rewrite it on every
// pass and Redact would never settle. The part of a match that lies outside
// such an occurrence is still replaced, so a match that runs from a
// replacement into new text redacts the new text, and a match that lies
// wholly inside replacements changes nothing.
//
// Known limit: a pattern whose match can run into or out of "[REDACTED]"
// ("D\]x", "\w\[", "x\["), or that depends on the character next to one or
// on context (\b, \B, an optional group as in "(x)?y"), can match again in
// the next pass, against the replacement this pass wrote, and take more text
// each time; this already held for those classes before replacements were
// kept. Nothing a pattern matched stays in clear, but Redact is a fixed point
// only once the text such a pattern can reach is used up. A cut at
// MaxFieldRunes inside a replacement an extra pattern wrote can also change
// on the next Clean. Such patterns should be avoided.
func replaceExtra(re *regexp.Regexp, s string) string {
	occ := replacementSpans(s)
	var sb strings.Builder
	last := 0
	redact := func(from, to int) {
		sb.WriteString(s[last:from])
		sb.WriteString(Replacement)
		last = to
	}
	j := 0 // first occurrence that ends after the current match starts
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		start, end := m[0], m[1]
		if len(m) >= 4 && m[2] >= 0 {
			start, end = m[2], m[3]
		}
		if end <= start {
			continue
		}
		for j < len(occ) && occ[j][1] <= start {
			j++
		}
		pos := start
		for k := j; pos < end; k++ {
			if k == len(occ) || occ[k][0] >= end {
				redact(pos, end)
				break
			}
			if occ[k][0] > pos {
				redact(pos, occ[k][0])
			}
			if occ[k][1] > pos {
				pos = occ[k][1]
			}
		}
	}
	sb.WriteString(s[last:])
	return sb.String()
}

// replacementSpans returns the [start, end) byte ranges of the occurrences of
// Replacement in s, in order. They cannot overlap each other: Replacement has
// one "[", at its start.
func replacementSpans(s string) [][2]int {
	var spans [][2]int
	for off := 0; ; {
		i := strings.Index(s[off:], Replacement)
		if i < 0 {
			return spans
		}
		spans = append(spans, [2]int{off + i, off + i + len(Replacement)})
		off += i + len(Replacement)
	}
}

// Clean returns s as safe to show: redacted, escaped (see Escape), redacted
// again over the escaped text, further list entries hidden (see listRule), cut
// to MaxFieldRunes. The result is one line
// of valid UTF-8, and a fixed point of Clean, except where a rule replaces a
// value that held white space inside a URL: a second Clean can then take what
// is left as user info and hide more. nil uses the built-in patterns.
func (r *Redactor) Clean(s string) string {
	if r == nil {
		r = defaultRedactor
	}
	return truncate(hideList(r.redact(Escape(r.redact(s)))), MaxFieldRunes)
}

// truncate cuts s to runes characters and ends a cut text with "...". The
// result is a fixed point of a second call of the same length: it holds the
// first runes characters and "...", and the next call cuts at the same rune
// boundary, which reproduces it. The text before the boundary is unchanged
// too, because it is already redacted: the text that reaches here has been
// through Redact twice, so every value a pattern can see in it is the
// replacement itself. Appending "..." can start a value only directly behind a
// keyword separator, where the replacement it produces brings the boundary
// back to the same rune; the rules that depend on what follows allow for it
// (lineEnd, nameFollows).
func truncate(s string, runes int) string {
	n := 0
	for i := range s {
		if n == runes {
			return s[:i] + "..."
		}
		n++
	}
	return s
}
