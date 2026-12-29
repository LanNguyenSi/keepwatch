package redact

import (
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The fake secrets are assembled at run time so that the source holds no
// string that looks like a real credential to a scanner.
var (
	fakeGitHub = "gh" + "p_" + strings.Repeat("a1B2", 9)
	fakeGHPAT  = "github" + "_pat_" + strings.Repeat("A1b2C3", 5)
	fakeNtfy   = "t" + "k_" + strings.Repeat("a1b2c3d4e5", 3)[:29]
	fakeAWS    = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
	fakeSlack  = "xo" + "xb-" + "123456789012-abcdefghijkl"
	fakeGoogle = "AI" + "za" + strings.Repeat("Ab1_-", 7)
	fakeStripe = "sk" + "_live_" + strings.Repeat("aB3", 8)
	fakeJWT    = "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiJ4In0." + "c2lnbmF0dXJlMTIzNDU2"
	fakeSK     = "s" + "k-" + strings.Repeat("aB3-", 12)
	fakeSKAnt  = "s" + "k-ant-api03-" + strings.Repeat("aB3_", 10)
	fakeGitLab = "gl" + "pat-" + strings.Repeat("aB3_", 5)
	fakeKey    = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU\nQyNTUxOQAAACD\n-----END OPENSSH PRIVATE KEY-----"
)

// positives: text that holds a secret. secret must not survive; keep must.
var positives = []struct {
	name, in, secret, keep string
}{
	{"private key block", "key: " + fakeKey + " end", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU", "key: [REDACTED private key] end"},
	{"rsa private key", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----", "MIIEowIBAAKCAQEA", "[REDACTED private key]"},
	{"encrypted private key", "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFHDBOBgkq\n-----END ENCRYPTED PRIVATE KEY-----", "MIIFHDBOBgkq", "[REDACTED private key]"},
	{"private key cut off", "head -----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg", "MIIEvQIBADANBg", "head [REDACTED private key]"},
	{"two private keys", fakeKey + " and " + fakeKey, "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU", "[REDACTED private key] and [REDACTED private key]"},
	{"password equals", "mysql --user=root password=hunter2 --host=x", "hunter2", "password=[REDACTED] --host=x"},
	{"password colon", "password: hunter2", "hunter2", "password: [REDACTED]"},
	{"upper case name", "DB_PASSWORD=hunter2", "hunter2", "DB_PASSWORD=[REDACTED]"},
	{"passwd", "passwd=hunter2", "hunter2", "passwd=[REDACTED]"},
	{"passphrase", "passphrase = correct horse", "correct", "passphrase = [REDACTED] horse"},
	{"secret", "client_secret=abcDEF123", "abcDEF123", "client_secret=[REDACTED]"},
	{"token", "api_token=abcDEF123456", "abcDEF123456", "api_token=[REDACTED]"},
	{"api key", "x-api-key: abcDEF123456", "abcDEF123456", "x-api-key: [REDACTED]"},
	{"apikey", "APIKEY=abcDEF123456", "abcDEF123456", "APIKEY=[REDACTED]"},
	{"access key", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI", "AWS_SECRET_ACCESS_KEY=[REDACTED]"},
	{"private key setting", "private_key=abc123def456", "abc123def456", "private_key=[REDACTED]"},
	{"credentials", "credentials=user:pw", "user:pw", "credentials=[REDACTED]"},
	{"double quoted value", `password="two words here" next`, "two words here", `password=[REDACTED] next`},
	{"single quoted value", `token='abc def' next`, "abc def", `token=[REDACTED] next`},
	{"json", `{"password": "hunter2", "user": "bob"}`, "hunter2", `{"password": [REDACTED], "user": "bob"}`},
	{"json secret key", `{"client_secret":"s3cr3t-value"}`, "s3cr3t-value", `{"client_secret":[REDACTED]}`},
	{"query string", "https://host/path?token=abc123&x=1", "abc123", "token=[REDACTED]&x=1"},
	{"env style list", "FOO=1 SECRET=abc BAR=2", "abc", "SECRET=[REDACTED] BAR=2"},
	{"flag with space", "curl --password hunter2 --silent", "hunter2", "--password [REDACTED] --silent"},
	{"short flag", "tool -token abcdef", "abcdef", "-token [REDACTED]"},
	{"api-key flag", "run --api-key abc123", "abc123", "--api-key [REDACTED]"},
	{"bearer", "Authorization: Bearer abcdef0123456789abcdef", "abcdef0123456789abcdef", "Authorization: [REDACTED]"},
	{"authorization basic", "authorization=Basic dXNlcjpwYXNz", "dXNlcjpwYXNz", "authorization=[REDACTED]"},
	{"authorization json", `"Authorization": "Bearer abc.def.ghi"`, "abc.def.ghi", `"Authorization": [REDACTED]`},
	{"bare bearer", "sent bearer abcdef0123456789abcdef.xyz to host", "abcdef0123456789abcdef", "bearer [REDACTED]"},
	{"url userinfo", "pull https://bob:s3cret@registry.example.com/img", "s3cret", "https://[REDACTED]@registry.example.com/img"},
	{"url token userinfo", "git clone https://" + fakeGitHub + "@github.example/repo.git", fakeGitHub, "https://[REDACTED]@github.example/repo.git"},
	{"url userinfo other scheme", "postgres://app:pw123@db.example:5432/app", "pw123", "postgres://[REDACTED]@db.example:5432/app"},
	{"aws key id", "key " + fakeAWS + " found", fakeAWS, "key [REDACTED] found"},
	{"github token", "token is " + fakeGitHub, fakeGitHub, "token is [REDACTED]"},
	{"github pat", "using " + fakeGHPAT, fakeGHPAT, "using [REDACTED]"},
	{"ntfy token", "ntfy auth " + fakeNtfy + " ok", fakeNtfy, "ntfy auth [REDACTED] ok"},
	{"slack token", "slack " + fakeSlack, fakeSlack, "slack [REDACTED]"},
	{"google key", "key " + fakeGoogle, fakeGoogle, "key [REDACTED]"},
	{"stripe key", "stripe " + fakeStripe, fakeStripe, "stripe [REDACTED]"},
	{"jwt", "jwt " + fakeJWT + " end", fakeJWT, "jwt [REDACTED] end"},
	{"two secrets in one text", "password=one token=two", "one", "password=[REDACTED] token=[REDACTED]"},
	{"multi line", "a\npassword=hunter2\nb", "hunter2", "a\npassword=[REDACTED]\nb"},

	// A token glued to the text in front of it, and a terminal color
	// sequence in front of a token.
	{"github token after a letter", "a" + fakeGitHub, fakeGitHub[4:], "a[REDACTED]"},
	{"github token after a digit", "7" + fakeGitHub, fakeGitHub[4:], "7[REDACTED]"},
	{"github token after an underscore", "run_" + fakeGitHub, fakeGitHub[4:], "run_[REDACTED]"},
	{"github token after a color sequence", "\x1b[31m" + fakeGitHub, fakeGitHub[4:], "\x1b[31m[REDACTED]"},
	{"github token after a long color sequence", "\x1b[1;38;5;196m" + fakeGitHub + "\x1b[0m", fakeGitHub[4:], "\x1b[1;38;5;196m[REDACTED]\x1b[0m"},
	{"github pat after a letter", "x" + fakeGHPAT, fakeGHPAT[8:], "x[REDACTED]"},
	{"gitlab token after a digit", "5" + fakeGitLab, fakeGitLab[8:], "5[REDACTED]"},
	{"slack token after a letter", "v" + fakeSlack, fakeSlack[6:], "v[REDACTED]"},
	{"aws key id after a color sequence", "\x1b[31m" + fakeAWS, fakeAWS[4:], "\x1b[31m[REDACTED]"},
	{"sk key after a color sequence", "\x1b[0m" + fakeSK, fakeSK[6:], "\x1b[0m[REDACTED]"},
	{"ntfy token after a color sequence", "\x1b[2m" + fakeNtfy, fakeNtfy[6:], "\x1b[2m[REDACTED]"},
	{"google key after a color sequence", "\x1b[2m" + fakeGoogle, fakeGoogle[6:], "\x1b[2m[REDACTED]"},
	{"stripe key after a color sequence", "\x1b[2m" + fakeStripe, fakeStripe[8:], "\x1b[2m[REDACTED]"},
	{"jwt after a color sequence", "\x1b[2m" + fakeJWT, fakeJWT[8:], "\x1b[2m[REDACTED]"},
	{"aws key id at the start", fakeAWS, fakeAWS[4:], "[REDACTED]"},

	// User info that is not directly behind the scheme, and a scheme glued to
	// the text in front of it.
	{"url user info after a space", "tcp:// bob:s3cret@host.example:2375", "s3cret", "tcp://[REDACTED]@host.example:2375"},
	{"url user info after a tab", "tcp://\tbob:s3cret@host.example", "s3cret", "tcp://[REDACTED]@host.example"},
	{"url user info after host text and a space", "tcp://aaa. bob:s3cret@host.example", "s3cret", "tcp://[REDACTED]@host.example"},
	{"url user info after host text and a tab", "tcp://aaa.\tbob:s3cret@host.example", "s3cret", "tcp://[REDACTED]@host.example"},
	{"url user info after host text and a comma", "tcp://aaa.,bob:s3cret@host.example", "s3cret", "tcp://[REDACTED]@host.example"},
	{"url user info after host text, a comma and a space", "tcp://aaa., bob:s3cret@host.example", "s3cret", "tcp://[REDACTED]@host.example"},
	{"url user info after a comma, a space and a tab", "tcp://, \tbob:s3cret@host.example", "s3cret", "tcp://[REDACTED]@host.example"},
	{"url user info, empty user, after a space", "redis://x :hunter2@host.example", "hunter2", "redis://[REDACTED]@host.example"},
	{"url scheme after a digit", "1https://bob:s3cret@host.example/x", "s3cret", "1https://[REDACTED]@host.example/x"},
	{"url scheme after an underscore", "_ssh://bob:s3cret@host.example", "s3cret", "_ssh://[REDACTED]@host.example"},

	{"url second credential behind the first", "tcp://u:p@h1.example, bob:s3cret@h2.example", "s3cret", "tcp://[REDACTED]@h2.example"},
	// A list of addresses is hidden as a whole in one pass, the host names
	// between the passwords included.
	{"url list, then a flag behind NUL bytes", "tcp://h\x00--password\x00one two:three@four", "four", "--password\x00[REDACTED]"},
	{"url list, comma and space", "tcp://h1, a:s3cret1@h2, b:s3cret2@h3, c:s3cret3@h4", "s3cret", "tcp://[REDACTED]@h4"},
	{"url list, space", "tcp://h1 a:s3cret1@h2 b:s3cret2@h3 c:s3cret3@h4", "s3cret", "tcp://[REDACTED]@h4"},
	{"url list, tab", "tcp://h1\ta:s3cret1@h2\tb:s3cret2@h3\tc:s3cret3@h4", "s3cret", "tcp://[REDACTED]@h4"},
	{"url list, a password in the first of four", "tcp://a:s3cret0@h1, b:s3cret1@h2, c:s3cret2@h3, d:s3cret3@h4", "s3cret", "tcp://[REDACTED]@h4"},
	// A secret value behind a listed address is left to the rule of its name,
	// also where the value holds what looks like user info.
	{"url list, then a name and value", "tcp://h a:p@x password:s3cret@tail", "tail", "tcp://[REDACTED]@x password:[REDACTED]"},
	{"url list, then a quoted value", "tcp://h a:p@x password:'one@two three four'", "three", "tcp://[REDACTED]@x password:[REDACTED]"},
	{"url list, then a cookie header", "tcp://h a:p@x Cookie:sid=one@two; other=three", "three", "tcp://[REDACTED]@x Cookie:[REDACTED]"},
	{"url list, then a flag with a value", "tcp://h a:p@x --password=x:y@tail", "tail", "tcp://[REDACTED]@x --password=[REDACTED]"},
	{"url list, a password that holds a name and value", "tcp://h1, a:s3cret1@h2, b:token=s3cret2@h3, c:s3cret3@h4", "s3cret", "tcp://[REDACTED]@h4"},
	{"url list, several spaces", "tcp://h1,  a:s3cret1@h2,  b:s3cret2@h3,  c:s3cret3@h4", "s3cret", "tcp://[REDACTED]@h4"},
	{"url list, upper case scheme", "TCP://h1, a:s3cret1@h2, b:s3cret2@h3", "s3cret", "TCP://[REDACTED]@h3"},
	{"url, a digit in the scheme", "socks5://a:s3cret@h", "s3cret", "socks5://[REDACTED]@h"},
	{"url list, punctuation and digits in every part", `socks5://h.1="é:[,80" ,.é"[=1x@h.1="é:[,80" u@1.é="[a],b:s3cret.é="[,=@1@h`, "s3cret", "socks5://[REDACTED]@h"},
	{"url list, an empty user name", "tcp://h, a:p@h1, :s3cret@h2", "s3cret", "tcp://[REDACTED]@h2"},
	{"url list, a value hidden on its own", "tcp://h, " + fakeGitHub + " c:s3cret@h", "s3cret", "tcp://[REDACTED]@h"},
	{"url list, a token between two entries", "tcp://h, token@h2, b:s3cret@h3", "s3cret", "tcp://[REDACTED]@h3"},
	{"url list, a name and value between two entries", "tcp://h a:s3cret1@h1 DB_PASS=s3cret2 b:s3cret3@h2", "s3cret", "tcp://[REDACTED]@h2"},
	{"url list, a user that ends in a secret word", "tcp://h1, a:s3cret1@h2, x-access-token:s3cret2@h3, b:s3cret3@h4", "s3cret", "tcp://[REDACTED]@h4"},
	{"url after a word that looks like a mailto link", "https://example.com mailto:admin@example.com", "mailto:admin", "https://[REDACTED]@example.com"},
	{"authorization after a color sequence", "\x1b[31mAuthorization: Bearer abcdef0123456789abcdef", "abcdef0123456789", "\x1b[31mAuthorization: [REDACTED]"},
	{"cookie after a color sequence", "\x1b[0mCookie: sid=abcdef", "abcdef", "\x1b[0mCookie: [REDACTED]"},
	{"bearer after a color sequence", "\x1b[1mbearer abcdef0123456789abcdef.xyz", "abcdef0123456789", "\x1b[1mbearer [REDACTED]"},
	{"authorization behind a long s", "\u017fauthorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz", "authorization: [REDACTED]"},
	{"cookie behind the Kelvin sign", "\u212acookie: sid=abcdef", "abcdef", "cookie: [REDACTED]"},
	{"bearer behind a long s", "\u017fbearer abcdef0123456789abcdef", "abcdef0123456789", "bearer [REDACTED]"},
	{"flag after a color sequence", "\x1b[32m--password hunter2", "hunter2", "--password [REDACTED]"},
	{"pass after a color sequence", "\x1b[32mpass=hunter2", "hunter2", "pass=[REDACTED]"},
	{"pwd after a color sequence", "\x1b[32mpwd=hunter2", "hunter2", "pwd=[REDACTED]"},
	// Env-style names: the secret word is the last word of the name.
	{"secret key", "SECRET_KEY=hunter2 next", "hunter2", "SECRET_KEY=[REDACTED] next"},
	{"secret-key lower", "secret-key: hunter2", "hunter2", "secret-key: [REDACTED]"},
	{"auth key", "AUTH_KEY=hunter2", "hunter2", "AUTH_KEY=[REDACTED]"},
	{"auth key, colon", "auth-key: hunter2", "hunter2", "auth-key: [REDACTED]"},
	{"auth key, no separator", "authkey=hunter2", "hunter2", "authkey=[REDACTED]"},
	{"signing key, colon", "signing_key: hunter2", "hunter2", "signing_key: [REDACTED]"},
	{"encryption key, colon", "encryption-key: hunter2", "hunter2", "encryption-key: [REDACTED]"},
	{"master key", "master_key=hunter2", "hunter2", "master_key=[REDACTED]"},
	{"master key, colon, no separator", "masterkey: hunter2", "hunter2", "masterkey: [REDACTED]"},
	{"signing key", "SIGNING_KEY=hunter2", "hunter2", "SIGNING_KEY=[REDACTED]"},
	{"encryption key", "ENCRYPTION_KEY=hunter2", "hunter2", "ENCRYPTION_KEY=[REDACTED]"},
	{"db pass", "DB_PASS=hunter2", "hunter2", "DB_PASS=[REDACTED]"},
	{"mysql pwd", "MYSQL_PWD=hunter2 mysql", "hunter2", "MYSQL_PWD=[REDACTED] mysql"},
	{"pwd alone", "pwd=hunter2", "hunter2", "pwd=[REDACTED]"},
	{"pwd after a space", "run pwd=hunter2", "hunter2", "run pwd=[REDACTED]"},
	{"pass colon", "db.pass: hunter2", "hunter2", "db.pass: [REDACTED]"},
	{"env key suffix", "STRIPE_KEY=hunter2", "hunter2", "STRIPE_KEY=[REDACTED]"},
	{"env token suffix", "DEPLOY_TOKEN=hunter2", "hunter2", "DEPLOY_TOKEN=[REDACTED]"},
	{"env secret suffix", "OAUTH_CLIENT_SECRET=hunter2", "hunter2", "OAUTH_CLIENT_SECRET=[REDACTED]"},
	{"env list", "A=1 DB_PASS=hunter2 B=2", "hunter2", "DB_PASS=[REDACTED] B=2"},

	// Cookies: the whole header value.
	{"cookie", "Cookie: theme=dark; session=abcdef", "abcdef", "Cookie: [REDACTED]"},
	{"set-cookie", "Set-Cookie: theme=dark; sid=abcdef; HttpOnly", "abcdef", "Set-Cookie: [REDACTED]"},
	{"cookie lower case, equals", "cookie=a=1;sid=abcdef", "abcdef", "cookie=[REDACTED]"},
	{"cookie in a header block", "Host: x\ncookie: sid=abcdef\nAccept: */*", "abcdef", "cookie: [REDACTED]\nAccept: */*"},

	// More token shapes.
	{"sk key", "key " + fakeSK + " end", fakeSK, "key [REDACTED] end"},
	{"sk-ant key", "key " + fakeSKAnt + " end", fakeSKAnt, "key [REDACTED] end"},
	{"gitlab token", "using " + fakeGitLab + " end", fakeGitLab, "using [REDACTED] end"},

	// PEM headers in any case.
	{"pem lower case", "-----begin rsa private key-----\nMIIabc\n-----end rsa private key-----", "MIIabc", "[REDACTED private key]"},
	{"pem mixed case, cut off", "x -----Begin Private Key-----\nMIIabc", "MIIabc", "x [REDACTED private key]"},

	// Quoted values with backslash escapes, and quotes that never close.
	{"escaped quote in a value", `password="a\"bc" next`, "bc", `password=[REDACTED] next`},
	{"escaped quote, single quotes", `token='a\'bc' next`, "bc", `token=[REDACTED] next`},
	{"escaped backslash at the end", `password="ab\\" next`, "ab", `password=[REDACTED] next`},
	{"quote that is never closed", `password="abc def`, "abc", `password=[REDACTED]`},
	{"quote that is never closed, ends in a backslash", `password="abc\`, "abc", `password=[REDACTED]`},
	{"apostrophe inside a value", "password=hun'ter2 next", "ter2", "password=[REDACTED] next"},

	// User info up to the last @ before the host.
	{"url password with an at sign", "https://user:p@ssw0rd@host.example/x", "ssw0rd", "https://[REDACTED]@host.example/x"},
	{"url user info with two at signs", "git clone https://a@b:c@d@host.example/repo", "c@d", "https://[REDACTED]@host.example/repo"},
	{"url empty user, password", "redis://:hunter2@host.example:6379/0", "hunter2", "redis://[REDACTED]@host.example:6379/0"},

	// A NUL byte separates command line arguments like a space.
	{"flag, NUL before the value", "--password\x00hunter2\x00--host\x00x", "hunter2", "--password\x00[REDACTED]\x00--host\x00x"},
	{"short flag, NUL before the value", "tool\x00-token\x00hunter2", "hunter2", "-token\x00[REDACTED]"},
	{"value ends at a NUL", "mysql\x00--password=hunter2\x00--host=x", "hunter2", "--password=[REDACTED]\x00--host=x"},
	{"flag at the start", "--password hunter2", "hunter2", "--password [REDACTED]"},
	{"single dash flag", "tool -password hunter2", "hunter2", "-password [REDACTED]"},
	{"flag with a prefix", "tool --db-password hunter2 x", "hunter2", "--db-password [REDACTED] x"},
	{"upper-case flag", "tool --Password hunter2", "hunter2", "--Password [REDACTED]"},
	{"upper-case token flag", "tool -TOKEN hunter2", "hunter2", "-TOKEN [REDACTED]"},
	{"api-key flag after a command", "cmd --api-key hunter2", "hunter2", "--api-key [REDACTED]"},
	{"quoted flag", `cmd "--token" hunter2`, "hunter2", `"--token" [REDACTED]`},
	{"single quoted flag", `cmd '--token' hunter2`, "hunter2", `'--token' [REDACTED]`},
	{"flag after an equals sign", "x=--password hunter2", "hunter2", "x=--password [REDACTED]"},
	{"flag after a paren", "(--password hunter2)", "hunter2", "(--password [REDACTED]"},
	{"flag after a bracket", "[--password hunter2]", "hunter2", "[--password [REDACTED]"},
	{"flag after a comma", "a,--password hunter2", "hunter2", "a,--password [REDACTED]"},
	{"flag after a newline", "a\n--password hunter2", "hunter2", "a\n--password [REDACTED]"},
	{"flag after a semicolon", "a;--token hunter2", "hunter2", "a;--token [REDACTED]"},
	{"triple dash flag", "tool ---password hunter2", "hunter2", "---password [REDACTED]"},
	{"flag at the start, NUL", "--password\x00hunter2", "hunter2", "--password\x00[REDACTED]"},
	{"two flags", "--password a --token b", "b", "--password [REDACTED] --token [REDACTED]"},
	{"flag after an identifier with a flag-like word", "prohibit-password --password hunter2", "hunter2", "prohibit-password --password [REDACTED]"},
}

// negatives: text that has the look of a secret but is none, plus the shapes
// our own probes print. It must pass unchanged.
var negatives = []string{
	"https://h1/x, a:p@h2, b:q@h3",
	"passwordauthentication yes",
	"openssl 3.0.2-0ubuntu1.18",
	"libssl3 3.0.2-0ubuntu1.18 amd64",
	"SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
	"alice:SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG",
	"token_file /etc/keepwatch/token",
	"bypass=1",
	"compass: north",
	"passes: 3",
	"/usr/bin/pwd",
	"pwdx 1234",
	"pwd",
	"ssh_host_key_algorithms ssh-ed25519",
	"authorized_keys:3",
	"/home/alice/.ssh/authorized_keys:3",
	"monkey=banana",
	"https://example.com/path@user",
	"https://example.com?next=a@b",
	"a cookie jar",
	"effective value: yes; allowed: no",
	"passwordauthentication: no",
	"permitemptypasswords no",
	"token_file: /etc/keepwatch/ntfy.token",
	"kbdinteractiveauthentication no",
	"PermitRootLogin prohibit-password",
	"prohibit-password or without-password",
	"no-password login",
	"without-password or no",
	"no or prohibit-password or without-password",
	"sshd permitrootlogin is yes, expected no or prohibit-password or without-password",
	"sshd passwordauthentication is yes, expected no",
	"sshd kbdinteractiveauthentication is yes, expected no",
	"sshd x11forwarding is yes, expected no",
	"effective value: yes; allowed: no, prohibit-password, without-password",
	"effective value: yes; allowed: no",
	"x-token value",
	"pre--password value",
	"a---token value",
	"my_-password value",
	"authorized_keys: /home/deploy/.ssh/authorized_keys",
	"user:SHA256:uU0nuZNNPgilLlLX2n2r+sSE7+N6U4DukIj3rOLvzek",
	"tcp/0.0.0.0:8080",
	"udp/[fe80::1]%eth0:546",
	"fail2ban.service",
	"state: inactive",
	"CN example.com, not after 2026-12-01, 20 days left",
	"/var/run/reboot-required",
	"(7 more not shown)",
	"7 further items are not listed, the limit is 100 items",
	"package lists are 3 hours old; limit is 48 hours",
	"docker.sock mounted into container web",
	"a basic configuration of the secretary",
	"the bearer of this message",
	"a token of appreciation",
	"https://example.com/path?x=1",
	"ssh://example.com:22/repo",
	"contact: admin@example.com",
	"mailto:admin@example.com",
	"password",
	"password was changed",
	"password: ",
	"--password-stdin",
	"tool --password --verbose",
	"--token-file /etc/token",
	"tk_short",
	"gh" + "p_short",
	"s" + "k-short",
	"gl" + "pat-short",
	"desk-" + strings.Repeat("a", 30),
	"risk-assessment-for-the-whole-production-system",
	"AKIA-not-a-key",
	"id: 0123456789abcdef0123456789abcdef",
	"sha256:" + strings.Repeat("ab", 32),
	"héllo wörld, 日本語",
	// Words and lists that only look like the shapes above.
	"highghp is a word",
	"ghpx and ghp_ and ghp_short",
	// arrays without a secret flag in front of a value
	`["--host","db.example"]`,
	`["--password-file","/run/secrets/db"]`,
	`["--password",""]`,
	`["--token","-v"]`,
	`['--api-key', '--verbose']`,
	`["--password"] then "x"`,
	`["prohibit-password","yes"]`,
	"see ghp for details",
	"xox is not a slack token",
	"tcp://127.0.0.1:2375, udp://[::]:53",
	"tcp://127.0.0.1:2375 udp://[::]:53",
	"https://example.com/a, b:c@d.example",
	"https://example.com, then mail admin@example.com",
	"https://example.com/docs, user:pw@host is not a url",
	"allowed hosts: https://a.example, https://b.example",
	"owners: a@x.example, b@y.example, c@z.example",
	"http://localhost:8080 admin@corp.example",
	"http://localhost:8080, admin@corp.example",
	"a, b, c: d@e",
	"scheme:// alone",
	"https:// ",
	"",
}

func TestPositivesAreRedacted(t *testing.T) {
	r := Default()
	for _, p := range positives {
		t.Run(p.name, func(t *testing.T) {
			got := r.Redact(p.in)
			if strings.Contains(got, p.secret) {
				t.Errorf("secret %q survived in %q", p.secret, got)
			}
			if !strings.Contains(got, p.keep) {
				t.Errorf("Redact(%q)\n got %q\nwant it to contain %q", p.in, got, p.keep)
			}
			if again := r.Redact(got); again != got {
				t.Errorf("not idempotent: %q then %q", got, again)
			}
			if clean := r.Clean(p.in); strings.Contains(clean, p.secret) {
				t.Errorf("Clean leaks the secret: %q", clean)
			}
		})
	}
}

func TestNegativesAreUntouched(t *testing.T) {
	r := Default()
	for _, in := range negatives {
		if got := r.Redact(in); got != in {
			t.Errorf("Redact(%q) = %q, want it unchanged", in, got)
		}
	}
}

func TestNilRedactorUsesTheBuiltIns(t *testing.T) {
	var r *Redactor
	if got := r.Clean("password=x"); got != "password=[REDACTED]" {
		t.Errorf("Clean = %q", got)
	}
}

func TestExtraPatterns(t *testing.T) {
	r, err := New([]string{`corp-[0-9]{4}`, `session=([a-z]+);`, `(?i)internal-host-\w+`})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"id corp-1234 end":            "id [REDACTED] end",
		"cookie session=abcdef; path": "cookie session=[REDACTED]; path", // only the group
		"at Internal-Host-Alpha now":  "at [REDACTED] now",
		"corp-1111 corp-2222":         "[REDACTED] [REDACTED]",
		"nothing here":                "nothing here",
		"password=x corp-1234":        "password=[REDACTED] [REDACTED]", // built-ins still apply
	}
	for in, want := range cases {
		if got := r.Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExtraPatternWithAnOptionalGroupThatDidNotMatch(t *testing.T) {
	r, err := New([]string{`key(=(\w+))?`})
	if err != nil {
		t.Fatal(err)
	}
	// The first group is "=value"; without it the whole match is replaced.
	if got := r.Redact("key=abc and key"); got != "key[REDACTED] and [REDACTED]" {
		t.Errorf("got %q", got)
	}
}

func TestExtraPatternThatCanMatchEmptyDoesNotMangleText(t *testing.T) {
	// ValidatePattern rejects patterns that match "", but a pattern can
	// match empty at some positions only. Empty matches are skipped.
	re := mustCompile(t, `x*`)
	if got := replaceExtra(re, "abc"); got != "abc" {
		t.Errorf("got %q", got)
	}
	if got := replaceExtra(re, "axxb"); got != "a[REDACTED]b" {
		t.Errorf("got %q", got)
	}
}

// fixedPointExtraPatterns are extra patterns that can match inside the
// replacement text or rebuild a match around it. None of them can start
// inside the replacement text and run past its end: that class is a known
// limit, pinned by TestExtraPatternThatCrossesTheReplacementBoundaryIsAKnownLimit.
var fixedPointExtraPatterns = []string{
	`E`, `RED`, `D\]`, `\[`, `\]`, `[A-Z\]]+`, `\[REDACTED\]\w+`, `(E)D`,
}

// fixedPointExtraInputs are texts with replacements in them, next to text the
// patterns above match, plus cuts at MaxFieldRunes right next to a replacement.
func fixedPointExtraInputs() []string {
	pem := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----"
	return []string{
		"[REDACTED]", "x[REDACTED]x", "[REDACTED]xx", "[REDACTED]SECRET",
		"[REDACTED][REDACTED]", "E[REDACTED]E", "password=hunter2 E",
		pem, "tab\there", "before " + pem + " after E",
		strings.Repeat("a", MaxFieldRunes-len(Replacement)) + Replacement + "tail",
		strings.Repeat("a", MaxFieldRunes) + Replacement + "tail",
		strings.Repeat("a", MaxFieldRunes-len(Replacement)-1) + Replacement + "Dx",
	}
}

func TestCleanIsAFixedPointWithExtraPatterns(t *testing.T) {
	for _, pattern := range fixedPointExtraPatterns {
		r, err := New([]string{pattern})
		if err != nil {
			t.Fatalf("pattern %q: %v", pattern, err)
		}
		for _, in := range fixedPointExtraInputs() {
			once := r.Clean(in)
			if twice := r.Clean(once); twice != once {
				t.Errorf("pattern %q: Clean is not a fixed point on %.60q:\nonce  %.120q\ntwice %.120q", pattern, in, once, twice)
			}
			red := r.Redact(in)
			if again := r.Redact(red); again != red {
				t.Errorf("pattern %q: Redact is not a fixed point on %.60q:\nonce  %.120q\ntwice %.120q", pattern, in, red, again)
			}
		}
	}
}

func TestExtraPatternsKeepExistingReplacementsAndRedactTheRest(t *testing.T) {
	cases := []struct {
		pattern, in, want string
	}{
		// Wholly inside a replacement: nothing changes.
		{`E`, "[REDACTED]", "[REDACTED]"},
		{`RED`, "x[REDACTED]x", "x[REDACTED]x"},
		{`\[`, "[REDACTED][REDACTED]", "[REDACTED][REDACTED]"},
		// A match that runs out of a replacement redacts the new text.
		{`[A-Z\]]+`, "[REDACTED]SECRET", "[REDACTED][REDACTED]"},
		{`\[REDACTED\]\w+`, "[REDACTED]tail", "[REDACTED][REDACTED]"},
		// A match that runs into a replacement redacts the text before it.
		{`\w+\[`, "abc[REDACTED]", "[REDACTED][REDACTED]"},
		// Text next to a replacement that the pattern matches on its own.
		{`corp-[0-9]{4}`, "[REDACTED]corp-1234", "[REDACTED][REDACTED]"},
		{`corp-[0-9]{4}`, "corp-1234[REDACTED]corp-5678", "[REDACTED][REDACTED][REDACTED]"},
		// Both ends outside, a replacement in the middle: two pieces.
		{`\w+\[REDACTED\]\w+`, "ab[REDACTED]cd", "[REDACTED][REDACTED][REDACTED]"},
		// Several replacements inside one match.
		{`[A-Z\[\]]+`, "[REDACTED]X[REDACTED]Y", "[REDACTED][REDACTED][REDACTED][REDACTED]"},
		// A group: only the group is replaced, and replacements inside it stay.
		{`k=(\S+)`, "k=[REDACTED]tail", "k=[REDACTED][REDACTED]"},
		// Text without a replacement is unchanged by the overlap handling.
		{`E`, "TEST E", "T[REDACTED]ST [REDACTED]"},
	}
	for _, c := range cases {
		r, err := New([]string{c.pattern})
		if err != nil {
			t.Fatalf("pattern %q: %v", c.pattern, err)
		}
		if got := r.Redact(c.in); got != c.want {
			t.Errorf("pattern %q: Redact(%q) = %q, want %q", c.pattern, c.in, got, c.want)
		}
	}
}

// A pattern whose match can run into or out of "[REDACTED]", or that depends
// on context, is a known limit of the extra patterns (docs/running.md). One Redact pass
// replaces only the text outside the existing replacements, so the text it
// matches is never left in clear; but the new replacement ends in the same
// way the old one does, so the next pass can match from inside it again and
// takes one more adjacent character. Redact is then not a fixed point after
// one pass; it settles once the text the pattern can reach is used up.
func TestExtraPatternThatCrossesTheReplacementBoundaryIsAKnownLimit(t *testing.T) {
	cases := []struct {
		pattern, in string
		passes      []string // the result of the first, second, ... Redact pass
	}{
		{`D\]x`, "[REDACTED]xx", []string{
			"[REDACTED][REDACTED]x",
			"[REDACTED][REDACTED][REDACTED]",
		}},
		{`\w\[`, "ab[REDACTED]", []string{
			"a[REDACTED][REDACTED]",
			"[REDACTED][REDACTED][REDACTED]",
		}},
		{`x\[`, "xx[REDACTED]", []string{
			"x[REDACTED][REDACTED]",
			"[REDACTED][REDACTED][REDACTED]",
		}},
		// No replacement in the input: a word boundary that the replacement
		// written by the pass creates ("]x"), one more character per pass.
		{`\bx`, "xxxxx", []string{
			"[REDACTED]xxxx",
			"[REDACTED][REDACTED]xxx",
			"[REDACTED][REDACTED][REDACTED]xx",
			"[REDACTED][REDACTED][REDACTED][REDACTED]x",
			"[REDACTED][REDACTED][REDACTED][REDACTED][REDACTED]",
		}},
	}
	for _, c := range cases {
		r, err := New([]string{c.pattern})
		if err != nil {
			t.Fatalf("pattern %q: %v", c.pattern, err)
		}
		got := c.in
		for i, want := range c.passes {
			got = r.Redact(got)
			if got != want {
				t.Errorf("pattern %q: pass %d of %q = %q, want %q", c.pattern, i+1, c.in, got, want)
			}
		}
		if again := r.Redact(got); again != got {
			t.Errorf("pattern %q: %q is not settled after %d passes: %q", c.pattern, c.in, len(c.passes), again)
		}
	}

	// Every pass takes exactly one more character of the run: the limit is
	// one adjacent character per pass, never more, and nothing is left in
	// clear once the passes are used up.
	r, err := New([]string{`D\]x`})
	if err != nil {
		t.Fatal(err)
	}
	const run = 5
	got := "[REDACTED]" + strings.Repeat("x", run)
	for pass := 1; pass <= run; pass++ {
		got = r.Redact(got)
		if want := run - pass; strings.Count(got, "x") != want {
			t.Fatalf("pass %d: %d x left in %q, want %d", pass, strings.Count(got, "x"), got, want)
		}
	}
	if want := strings.Repeat(Replacement, run+1); got != want {
		t.Errorf("settled text = %q, want %q", got, want)
	}
}

func TestExtraPatternsLeaveNoSecretNextToAReplacement(t *testing.T) {
	cases := []struct{ pattern, in, secret string }{
		{`[A-Z\]]+`, "[REDACTED]SECRET", "SECRET"},
		{`\[REDACTED\]\w+`, "[REDACTED]tail", "tail"},
		{`corp-[0-9]{4}`, "[REDACTED]corp-1234", "corp-1234"},
		{`corp-[0-9]{4}`, "corp-1234[REDACTED]", "corp-1234"},
	}
	for _, c := range cases {
		r, err := New([]string{c.pattern})
		if err != nil {
			t.Fatalf("pattern %q: %v", c.pattern, err)
		}
		for name, out := range map[string]string{"Redact": r.Redact(c.in), "Clean": r.Clean(c.in)} {
			if strings.Contains(out, c.secret) {
				t.Errorf("pattern %q: %s(%q) = %q still holds %q", c.pattern, name, c.in, out, c.secret)
			}
		}
	}
}

func TestValidatePattern(t *testing.T) {
	bad := map[string]string{
		"":                                   "must not be empty",
		"(":                                  "valid regular expression",
		"[a-":                                "valid regular expression",
		`(?=x)`:                              "valid regular expression", // RE2 has no lookahead
		`a*`:                                 "empty string",
		`^`:                                  "empty string",
		`(a|)`:                               "empty string",
		strings.Repeat("a", MaxPatternLen+1): "limit is 256",
		`a{1001}`:                            "valid regular expression",
		// Valid, and small as text, but a program of thousands of
		// instructions that runs on every byte of every field.
		`(a|b|c|d|e){1000}x`:                       "3003 instructions, the limit is 1000",
		`[^x]{1000}[^y]{1000}x`:                    "too complex",
		`[a-z]{300}[0-9]{300}[A-Z]{300}[ -~]{300}`: "too complex",
		`a{1000}`:                              "too complex",
		fmt.Sprintf("a{%d}", MaxProgramSize-1): "1001 instructions", // one over the limit
	}
	for p, want := range bad {
		err := ValidatePattern(p)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ValidatePattern(%q) = %v, want an error containing %q", p, err, want)
		}
	}
	for _, p := range []string{`a`, `corp-\d+`, `(?i)secret`, strings.Repeat("a", MaxPatternLen), `[A-Z]{3}-[0-9]{6}`,
		`[a-f0-9]{64}`, `(?:[A-Za-z0-9]{8}-){4}[A-Za-z0-9]{12}`, `a{900}`, `(a|b|c|d|e){100}x`,
		fmt.Sprintf("a{%d}", MaxProgramSize-2)} {
		if err := ValidatePattern(p); err != nil {
			t.Errorf("ValidatePattern(%q) = %v", p, err)
		}
	}
}

func TestNewRejectsBadPatternsAndTooMany(t *testing.T) {
	if _, err := New([]string{"ok", "("}); err == nil || !strings.Contains(err.Error(), "pattern 2") {
		t.Errorf("err = %v", err)
	}
	many := make([]string, MaxPatterns+1)
	for i := range many {
		many[i] = "x"
	}
	if _, err := New(many); err == nil || !strings.Contains(err.Error(), "limit is 32") {
		t.Errorf("err = %v", err)
	}
	if _, err := New(many[:MaxPatterns]); err != nil {
		t.Errorf("exactly %d patterns: %v", MaxPatterns, err)
	}
	if r, err := New(nil); err != nil || r == nil {
		t.Errorf("New(nil) = %v, %v", r, err)
	}
}

func TestRedactionRunsInLinearTime(t *testing.T) {
	// An adversarial text for a backtracking engine; RE2 does not backtrack.
	big := strings.Repeat("password="+strings.Repeat("a", 50)+" ", 20000) + strings.Repeat("-----BEGIN PRIVATE KEY-----", 5000)
	r, err := New([]string{`(a+)+b`})
	if err != nil {
		t.Fatal(err)
	}
	out := r.Redact(big)
	if strings.Contains(out, strings.Repeat("a", 50)) {
		t.Error("secret survived in a large text")
	}
}

// replaceExtra keeps the occurrences of the replacement in a sorted list and
// walks it once; a search from the start of the list for every match would
// make a text with many replacements and many matches quadratic. The time for
// four times the text is compared with the time for the text, best of several
// runs: linear is about 4, quadratic about 16, and the limit leaves room for
// a loaded machine.
func TestReplaceExtraRunsInLinearTimeWithManyReplacements(t *testing.T) {
	re := mustCompile(t, `x`)
	best := func(n int) time.Duration {
		text := strings.Repeat("[REDACTED]x", n)
		want := strings.Repeat("[REDACTED][REDACTED]", n)
		var min time.Duration
		for i := 0; i < 5; i++ {
			start := time.Now()
			got := replaceExtra(re, text)
			d := time.Since(start)
			if got != want {
				t.Fatalf("n=%d: wrong result, %d bytes, want %d", n, len(got), len(want))
			}
			if i == 0 || d < min {
				min = d
			}
		}
		return min
	}
	const n = 8000
	small, large := best(n), best(4*n)
	if small < time.Millisecond {
		small = time.Millisecond
	}
	if ratio := float64(large) / float64(small); ratio > 10 {
		t.Errorf("%d replacements took %v, %d took %v: ratio %.1f, linear is about 4", n, small, 4*n, large, ratio)
	}
}

func TestCleanOrder(t *testing.T) {
	r := Default()
	// A private key block spans lines: it is redacted before the newlines
	// are escaped, so no line of the key survives.
	got := r.Clean("x\n" + fakeKey + "\ny")
	if got != `x\n[REDACTED private key]\ny` {
		t.Errorf("Clean = %q", got)
	}
	// A value ends at the end of its line: the newline is escaped after the
	// redaction, so it must not become part of the value.
	if got := r.Clean("password=abc\nnext=1"); got != `password=[REDACTED]\nnext=1` {
		t.Errorf("Clean = %q", got)
	}
	// Escape sequences in the text never survive.
	got = r.Clean("evil\x1b[2J\x1b]0;title\x07 done")
	if strings.ContainsAny(got, "\x1b\x07") || !strings.Contains(got, `\x1b[2J`) || !strings.Contains(got, `\x07`) {
		t.Errorf("Clean = %q", got)
	}
	// Further list entries are hidden after the second redaction: hidden
	// before it, they would take the header name it needs to find "s3cret".
	if got := r.Clean(`tcp://Authorization: ""pass:b x:@s3cret`); got != `tcp://Authorization: [REDACTED]` {
		t.Errorf("Clean = %q", got)
	}
	// The cut comes last: cut first, a list would lose the "@" behind the last
	// password that is left, and its start would be shown.
	if got := r.Clean(strings.Repeat("x", 1970) + " tcp://h1, a:p1@h2, b:p2@h3, c:s3cret@h4"); !strings.HasSuffix(got, "x tcp://[REDACTED]@h4") {
		t.Errorf("Clean ends in %q", got[1960:])
	}
}

// wholeValues: behind a keyword, a flag or an Authorization header the whole
// value is taken, and nothing behind it. want is what Clean shows.
var wholeValues = []struct {
	name, in, want string
}{
	// An Authorization header with any scheme word, the line behind it kept.
	{"api key scheme", "Authorization: ApiKey k3y-v4lue\nHost: x", `Authorization: [REDACTED]\nHost: x`},
	{"negotiate", "Authorization: Negotiate YIIabc+def==\r\nHost: x", `Authorization: [REDACTED]\r\nHost: x`},
	{"ntlm", "Proxy-Authorization: NTLM TlRMTVNT\nHost: x", `Proxy-Authorization: [REDACTED]\nHost: x`},
	{"aws signature", "Authorization: AWS4-HMAC-SHA256 Credential=AK/x, SignedHeaders=host, Signature=fe5f\nx-amz: 1", `Authorization: [REDACTED]\nx-amz: 1`},
	{"digest", `Authorization: Digest username="bob", response="6629f"` + "\nAccept: a", `Authorization: [REDACTED]\nAccept: a`},
	{"header behind a tab", "Authorization:\tApiKey abc def\nHost: x", `Authorization:[REDACTED]\nHost: x`},
	{"header value on the next line", "Authorization:\n abc\nHost: x", `Authorization:[REDACTED]\nHost: x`},
	{"header in a command line", "-H\x00Authorization: ApiKey abc def\x00https://x", `-H\x00Authorization: [REDACTED]\x00https://x`},
	{"quoted header argument", `curl -H "Authorization: NTLM TlRM abc" https://x`, `curl -H "Authorization: [REDACTED]" https://x`},
	{"quoted digest argument", `curl -H 'Authorization: Digest username="bob", response="x"' https://x`, `curl -H 'Authorization: [REDACTED]' https://x`},
	{"escaped quotes in a header argument", `-H "X-Authorization: Digest u=\"bob\", r=\"x\"" https://x`, `-H "X-Authorization: [REDACTED]" https://x`},
	{"unescaped quotes in a digest argument", `-H "Authorization: Digest username="bob", response="x y"" u`, `-H "Authorization: [REDACTED]" u`},
	{"unescaped quotes in a single quoted argument", `-H 'Authorization: Digest username='bob'' u`, `-H 'Authorization: [REDACTED]' u`},
	{"padding before the closing quote", `-H "Authorization: Basic dXNlcg=" https://x "y"`, `-H "Authorization: [REDACTED]" https://x "y"`},
	{"apostrophe in a header argument", `-H "Authorization: Key ab'cd ef" x`, `-H "Authorization: [REDACTED]" x`},
	{"header argument never closed", `"Authorization: Key abc` + "\nHost: x", `"Authorization: [REDACTED]\nHost: x`},
	{"json header with escaped quotes", `"Authorization": "Digest u=\"bob\"", "u": 1`, `"Authorization": [REDACTED], "u": 1`},
	{"token on the line behind the scheme word", "Authorization: Basic\n dXNl\nHost: x", `Authorization: [REDACTED]\nHost: x`},
	{"token on the line behind a quoted scheme word", `"Authorization: Bearer` + "\nabc\" x", `"Authorization: [REDACTED]" x`},
	{"nothing in the quotes of a header argument", `-H "Authorization: " k3y`, `-H "Authorization: [REDACTED]`},
	{"header value in a quote never closed", `Authorization: "abc def`, `Authorization: [REDACTED]`},
	{"text glued behind a quoted header value", `Authorization: "ab"cd`, `Authorization: [REDACTED]`},
	{"text glued behind a replacement in a header", "Authorization: [REDACTED]abc", `Authorization: [REDACTED]`},
	{"text behind a replaced header value", `Authorization: "abc" (retry), x`, `Authorization: [REDACTED] (retry), x`},
	{"tab behind a replaced header value", `Authorization: "abc"` + "\tretry\nHost: x", `Authorization: [REDACTED]\tretry\nHost: x`},

	// The lines behind a cookie header stay.
	{"cookie lines", "Cookie: a=b; c=d\nAccept: */*\nHost: x", `Cookie: [REDACTED]\nAccept: */*\nHost: x`},
	{"cookie behind a tab", "Cookie:\tsid=abc\r\nAccept: */*", `Cookie:[REDACTED]\r\nAccept: */*`},
	{"cookie behind a NUL", "Cookie:\x00sid=abc\x00next", `Cookie:[REDACTED]\x00next`},
	{"text behind a replacement in a cookie", "Cookie: [REDACTED]; sid=abc", `Cookie: [REDACTED]`},

	// Unquoted keyword values run to white space or NUL; ",", ";" and "&" end
	// them only before a further "name=".
	{"query parameter behind", "token=abc&x=1", "token=[REDACTED]&x=1"},
	{"connection string", "Server=x;Password=abc;Database=y", "Server=x;Password=[REDACTED];Database=y"},
	{"name with brackets behind", "token=abc,f[a.b]-c_1=2", "token=[REDACTED],f[a.b]-c_1=2"},
	{"comma in a value", "password=HEAD,TAIL next", "password=[REDACTED] next"},
	{"semicolon in a value", "password=HEAD;TAIL next", "password=[REDACTED] next"},
	{"ampersand in a value", "password=HEAD&TAIL next", "password=[REDACTED] next"},
	{"quote in a value", `password=HEAD"TAIL next`, "password=[REDACTED] next"},
	{"apostrophe in a value", "pwd=HEAD'TAIL next", "pwd=[REDACTED] next"},
	{"equals sign without a name", "DB_KEY=ab,=cd next", "DB_KEY=[REDACTED] next"},
	{"name without an equals sign", "password=ab,TAIL", "password=[REDACTED]"},
	{"value that starts with a comma", "password=,TAIL next", "password=[REDACTED] next"},
	{"value that starts with a comma at the end", "password=,TAIL", "password=[REDACTED]"},
	{"empty value", "password=&user=bob", "password=&user=bob"},
	{"value up to a NUL", "password=a,b\x00c", `password=[REDACTED]\x00c`},
	{"value up to a tab", "password=a,b\tc", `password=[REDACTED]\tc`},
	{"value up to a carriage return", "password=a,b\rc", `password=[REDACTED]\rc`},
	{"value up to a form feed", "password=a,b\fc", `password=[REDACTED]\x0cc`},
	{"dots behind a comma in a value", "password=ab,TAIL...", "password=[REDACTED]"},

	// A keyword or flag inside an unquoted value is still found.
	{"colon keyword inside a value", "token=a,pwd: hunter2 next", "token=[REDACTED] [REDACTED] next"},
	{"quoted value begun inside a value", `password=a,pwd:"x y" z`, "password=[REDACTED] z"},
	{"keyword behind a quote inside a value", `password=a"password: x`, "password=[REDACTED] [REDACTED]"},
	{"flag inside a value", `password=a,--password "x y" z`, "password=[REDACTED] [REDACTED] z"},
	{"keyword as a flag value", "--token password=abc def", "--token [REDACTED] def"},
	{"keyword behind bearer", "bearer aaaaaaaaaaaaaaaapassword= hunter2 x", "bearer [REDACTED] [REDACTED] x"},
	{"header behind bearer", "bearer authorization=https://k3y x", "bearer [REDACTED]"},
	{"keyword inside a header value", "Authorization: x pwd:\n k3y\nHost: x", `Authorization: [REDACTED]\n [REDACTED]\nHost: x`},

	// Flag values: quoted with their spaces, or the whole argument behind a NUL.
	{"quoted flag value", `--password "two words" next`, "--password [REDACTED] next"},
	{"single quoted flag value", `--token 'two words' next`, "--token [REDACTED] next"},
	{"escaped quote in a flag value", `--secret "a\" b" next`, "--secret [REDACTED] next"},
	{"flag value never closed", `--password "two words`, "--password [REDACTED]"},
	{"text glued to a quoted flag value", `--password "a b"c d`, "--password [REDACTED] d"},
	{"argument with spaces", "--password\x00two words\x00--host\x00x", `--password\x00[REDACTED]\x00--host\x00x`},
	{"token argument with spaces", "--token\x00a b\x00x", `--token\x00[REDACTED]\x00x`},
	{"argument behind two NULs", "--api-key\x00\x00a b", `--api-key\x00\x00[REDACTED]`},
	{"password argument with a dash", "--password\x00-a b\x00x", `--password\x00[REDACTED]\x00x`},
	{"passwd argument with a dash", "--passwd\x00-ab\x00x", `--passwd\x00[REDACTED]\x00x`},
	{"passphrase argument with a dash", "--passphrase\x00-ab\x00x", `--passphrase\x00[REDACTED]\x00x`},
	{"token argument with a dash", "--token\x00--verbose\x00x", `--token\x00--verbose\x00x`},
	{"secret argument with a dash", "--secret\x00-v", `--secret\x00-v`},
	{"secret argument", "--secret\x00a b", `--secret\x00[REDACTED]`},
	{"white space before the NUL", "--password \x00a b", "--password [REDACTED]"},
	{"quoted password flag before a NUL", "\"--password\"\x00a b", `"--password"\x00[REDACTED]`},
	{"quoted token flag before a NUL", "\"--token\"\x00a b", `"--token"\x00[REDACTED]`},

	// A flag or a name that is taken as a value asks for the value behind it.
	{"token flag behind a password flag", "mysql\x00--password\x00--token\x00k3y\x00db", `mysql\x00--password\x00[REDACTED]\x00[REDACTED]\x00db`},
	{"passphrase flag behind a flag without value", "pg_dump\x00--no-password\x00--passphrase\x00k3y x\x00db", `pg_dump\x00--no-password\x00[REDACTED]\x00[REDACTED]\x00db`},
	{"three flags", "--password\x00--passphrase\x00--passwd\x00k3y x\x00db", `--password\x00[REDACTED]\x00[REDACTED]\x00[REDACTED]\x00db`},
	{"quoted flag as a flag value", `--token "--password" k3y x`, "--token [REDACTED] [REDACTED] x"},
	{"flag glued behind a quoted value", `--password "A"--password "B"`, "--password [REDACTED] [REDACTED]"},
	{"name as a value", "pwd: pwd: k3y x", "pwd: [REDACTED] [REDACTED] x"},
	{"name as a value, separator apart", "pwd: pwd : k3y x", "pwd: [REDACTED] : [REDACTED] x"},
	{"quoted value behind a name taken as a value", `token: password="correct k3y" x`, "token: [REDACTED] x"},
	{"single quoted value behind a name taken as a value", `pwd: pwd='a k3y' x`, "pwd: [REDACTED] x"},
	{"quoted value behind a NAME_KEY taken as a value", `A_KEY=B_KEY="a k3y" x`, "A_KEY=[REDACTED] x"},
	{"a word that ends in pass is no name", "password=bypass: k3y", "password=[REDACTED] k3y"},
	{"a word that ends in a flag name is no flag", "--password\x00x-token\x00k3y", `--password\x00[REDACTED]\x00k3y`},
	{"apostrophe in a quoted value behind a taken name", `token: password="it's k3y" x`, "token: [REDACTED] x"},
	{"quote in a quoted value behind a taken name", `token: password='a"b k3y' x`, "token: [REDACTED] x"},
	{"quoted value behind a name behind a quote", `password=a"password="it's k3y" x`, "password=[REDACTED] x"},
	{"escaped quote in a quoted value behind a taken name", `token: password="a\" k3y" x`, "token: [REDACTED] x"},
	{"quoted value that ends in a name", `token="Enter password:" next`, "token=[REDACTED] next"},
	{"name with a closing quote as a value", `pwd: pwd": k3y x`, "pwd: [REDACTED] [REDACTED] x"},
	{"name as a value with nothing behind it", "pwd: pwd:", "pwd: [REDACTED]"},
	{"keyword inside a quoted value", `pwd="token=a",k3y`, "pwd=[REDACTED],k3y"},
	{"name without an opening quote behind a comma", `password=a,xb":k3y x`, "password=[REDACTED] x"},
	{"color sequence before a chained flag", "--password\x00\x1b[31m--token\x00k3y x", `--password\x00[REDACTED]\x00[REDACTED]`},
	{"color sequence before a chained pwd", "pwd: \x1b[31mpwd: k3y x", "pwd: [REDACTED] [REDACTED] x"},
	{"chained flag behind white space at its end", "--password\x00--token  \x00k3y x", `--password\x00[REDACTED]\x00[REDACTED]`},
	{"NAME-key with a hyphen", "DB-key=k3y x", "DB-key=[REDACTED] x"},
	{"NAME_KEY with a digit", "S3_KEY=k3y x", "S3_KEY=[REDACTED] x"},
	{"flag with a digit in its words", "--s3-secret k3y x", "--s3-secret [REDACTED] x"},
	{"apikey flag without a hyphen", "--apikey k3y x", "--apikey [REDACTED] x"},
	{"name behind a brace", "credentials: {password: k3y, user: bob}", "credentials: [REDACTED] [REDACTED] user: bob}"},
	{"name behind a JSON brace", `"credentials": {"password": "k3y"}`, `"credentials": [REDACTED] [REDACTED]}`},
	{"chain of names", "token: secret: api_key: k3y x", "token: [REDACTED] [REDACTED] [REDACTED] x"},
	{"NAME_KEY as a value", "A_KEY= B_KEY= k3y x", "A_KEY= [REDACTED] [REDACTED] x"},

	// A shell joins quoted strings, backslash pairs and other characters.
	{"apostrophe in a quoted flag value", `--password 'it'\''s a k3y' next`, "--password [REDACTED] next"},
	{"two quoted strings", `--password "a b""c k3y" next`, "--password [REDACTED] next"},
	{"joined quote never closed", `--password 'it'\''s a k3y`, "--password [REDACTED]"},
	{"escaped space", `--password a\ k3y next`, "--password [REDACTED] next"},
	{"quoted string behind plain text", `--password a"b k3y" next`, "--password [REDACTED] next"},
	{"unclosed double quote behind a pair", `--password x\ "k3y more`, "--password [REDACTED]"},
	{"value that starts with an escaped space", `--password \ k3y x`, "--password [REDACTED] x"},
	{"escaped quote in a joined quoted string", `--password a"x\" k3y" next`, "--password [REDACTED] next"},
	{"apostrophe behind plain text", `--password it's next`, "--password [REDACTED] next"},

	// What follows a flag replacement stays in the second pass.
	{"line behind a flag value", "--password k3y\nnext line", `--password [REDACTED]\nnext line`},
	{"argument behind a flag value", "--password k3y\x00next", `--password [REDACTED]\x00next`},
	{"tab behind a flag value", "--password k3y\tnext", `--password [REDACTED]\tnext`},
	{"text glued behind a replacement and dots", "--password [REDACTED]...k3y", "--password [REDACTED]"},

	// An open value goes on from the end of the text replaced around it.
	{"comma behind bearer", "bearer token=abcdefghijkl,k3y next", "bearer [REDACTED] next"},
	{"semicolon behind bearer", "bearer token=abcdefghijkl;k3y next", "bearer [REDACTED] next"},
	{"quote behind bearer", `bearer token=abcdefghijkl"k3y next`, "bearer [REDACTED] next"},
	{"name behind bearer", "bearer token=abcdefghijkl,x=1", "bearer [REDACTED],x=1"},

	// Compact JSON.
	{"compact JSON", `{"token":null,"user":"bob","msg":"failed"}`, `{"token":[REDACTED],"user":"bob","msg":"failed"}`},
	{"comma and an empty quoted name", `password=x,"":k3y next`, "password=[REDACTED] next"},
	{"comma and a quoted word without colon", `password=x,"k3y" next`, "password=[REDACTED] next"},

	// Header shapes.
	{"digest with unquoted parameters", `-H "Authorization: Digest username="bob", qop=auth, response="6629f k3y"" u`, `-H "Authorization: [REDACTED]" u`},
	{"digest with an empty parameter", `-H "Authorization: Digest cnonce="", response="k3y"" u`, `-H "Authorization: [REDACTED]" u`},
	{"digest behind an unquoted first parameter", `-H "Authorization: Digest algorithm=MD5,response="k3y"" u`, `-H "Authorization: [REDACTED]" u`},
	{"tab between parameters", "-H \"Authorization: Digest a=\"b\",\tresponse=\"k3y\"\" u", `-H "Authorization: [REDACTED]" u`},
	{"digest, token on the next line", "Authorization: Digest\nk3y\nHost: x", `Authorization: [REDACTED]\nHost: x`},
	{"escaped quotes in a quoted argument", `-H "Authorization: Token \"a\" k3y" u`, `-H "Authorization: [REDACTED]" u`},
	{"backslash in an unquoted parameter", `-H "Authorization: Digest a=x\\y, response="k3y"" u`, `-H "Authorization: [REDACTED]" u`},
	{"token scheme, token on the next line", "Authorization: Token\nk3y\nHost: x", `Authorization: [REDACTED]\nHost: x`},
	{"carriage return behind the header name", "Authorization:\rk3y\nHost: x", `Authorization:[REDACTED]\nHost: x`},
	{"NUL behind the header name", "Authorization:\x00k3y\nHost: x", `Authorization:[REDACTED]\nHost: x`},
	{"single quoted header value", "authorization='k3y' next", "authorization=[REDACTED] next"},
	{"semicolon behind a header value", `authorization="k3y"; next`, "authorization=[REDACTED]; next"},
	{"parenthesis behind a header value", `f(authorization="k3y") next`, "f(authorization=[REDACTED]) next"},
	{"brace behind a header value", `{"authorization":"k3y"} next`, `{"authorization":[REDACTED]} next`},
	{"bracket behind a header value", `[authorization="k3y"] next`, "[authorization=[REDACTED]] next"},

	// A flag and its value as two elements of a quoted array.
	{"array, double quotes", `["mysql","--password","k3y"]`, `["mysql","--password","[REDACTED]"]`},
	{"array, single quotes", `['mysql','--password','k3y']`, `['mysql','--password','[REDACTED]']`},
	{"array, spaces between the elements", `[ "--password" ,  "k3y" ]`, `[ "--password" ,  "[REDACTED]" ]`},
	{"array, line breaks and a comma in front", "['--token'\n\t,\n\t'k3y']", `['--token'\n\t,\n\t'[REDACTED]']`},
	{"array, space in front of the comma only", `["--password" ,"k3y"]`, `["--password" ,"[REDACTED]"]`},
	{"array, space in front of the comma only, more glued behind", `["--password" ,"k3y","db"] x`, `["--password" [REDACTED] x`},
	{"array, another flag with a longer name", `["--db-password","k3y"]`, `["--db-password","[REDACTED]"]`},
	{"array, spaces and escaped quotes in the value", `["--secret","a \"k3y\" b","x"]`, `["--secret","[REDACTED]","x"]`},
	{"array, value of a password flag with a dash", `["--passphrase","-k3y"]`, `["--passphrase","[REDACTED]"]`},
	{"array, value never closed", `["--password","k3y x`, `["--password","[REDACTED]`},
	{"array, value ends in a backslash", `["--password","k3y\`, `["--password","[REDACTED]`},
	{"array, value of another flag ends in a backslash", `["--token","k3y\`, `["--token","[REDACTED]`},
	{"a value behind white space that begins with a comma", `--password ,"k3y" x`, `--password [REDACTED] x`},
	{"array, comma already taken by the quoted value in front", `"pwd:"'--password' ,"k3y"`, `"pwd:[REDACTED]`},
	{"array, dash value of another flag behind a space and a comma", `["--token" ,"-k3y"]`, `["--token" [REDACTED]`},
	{"array, a flag as the value of a flag", `["--password","--token","k3y"]`, `["--password","[REDACTED]","[REDACTED]"]`},
	{"array, a flag as the value of a flag, spaced", `["--password" , "--token" , "k3y"]`, `["--password" , "[REDACTED]" , "[REDACTED]"]`},
	{"array, a name in the value", `["--password","pwd=","k3y"]`, `["--password","[REDACTED]"]`},
	{"array, a flag at the end of the value", `"--token" ,"run --password" k3y`, `"--token" ,"[REDACTED]" [REDACTED]`},
	{"array, escaped quote at the start of the value", `["--token","\"k3y"]`, `["--token","[REDACTED]"]`},
	{"array, upper case flag", `["--PASSWORD","k3y"]`, `["--PASSWORD","[REDACTED]"]`},
	{"array, CRLF in front of the comma", "[\"--token\"\r\n, \"k3y\"]", `["--token"\r\n, "[REDACTED]"]`},
	{"array, single quotes, space in front of the comma only", `['--password' ,'k3y']`, `['--password' ,'[REDACTED]']`},
	{"array, space in front of the comma only, spaced element behind", `["--token" ,"k3y", "x"]`, `["--token" ,"[REDACTED]", "x"]`},
	{"array, space in front of the comma only, other brackets behind", `f({["--token" ,"k3y"]})`, `f({["--token" ,"[REDACTED]"]})`},
	{"array, space in front of the comma only, value never closed", `["--token" ,"k3y x`, `["--token" ,"[REDACTED]`},
	{"array, flag taken by a name in front", `pwd='--password' ,"k3y"`, `pwd=[REDACTED] [REDACTED]`},
}

func TestWholeValuesAreTaken(t *testing.T) {
	r := Default()
	for _, c := range wholeValues {
		t.Run(c.name, func(t *testing.T) {
			got := r.Clean(c.in)
			if got != c.want {
				t.Errorf("Clean(%q)\n got %q\nwant %q", c.in, got, c.want)
			}
			if again := r.Clean(got); again != got {
				t.Errorf("not a fixed point: %q then %q", got, again)
			}
		})
	}
}

// cutTails hold shapes whose rule depends on what follows the value, so that a
// cut of Clean in or behind them could be read differently by the next Clean.
var cutTails = []string{
	"password=,x=1", "password=&user.name=bob", "password=a,x=1", "pwd=;token=abc",
	`token:,"user":1`, `{"token":null,"user":"b"}`, "pwd: pwd: abc x",
	"--password\x00--token\x00a b", "--password k3y\nnext", "bearer token=abcdefghijkl,k3y x",
	"Cookie: sid=abc\nAccept: x", "Cookie: sid=abc\x00next", "Cookie: sid=abc\rnext",
	"Authorization: Key abc\nHost: x", `"Authorization: Key abc" x`, `'Authorization: Key abc' x`,
	`"Authorization: Key abc` + "\x00next", "--password\x00a b\x00next",
	"authorization=\n\x00key abc", "Authorization:\tabc\nx", "Cookie:\x00\tsid=abc", `"Authorization:` + "\nabc\nx",
	`"Authorization": "abc", "u": 1`, "--password hunter2 x", `-token "a b" x`,
	`["--password","abc def","x"]`, `['--token' , 'abc']`, `["--password","-abc"]`, `["--token","--password","abc"]`,
}

func TestCleanIsAFixedPointAtEveryCut(t *testing.T) {
	r := Default()
	pad := strings.Repeat("a", MaxFieldRunes)
	for _, tail := range cutTails {
		t.Run(tail, func(t *testing.T) {
			t.Parallel()
			// Every place the cut can fall in what Clean shows of the tail.
			// The cut is the last step of Clean, so what Clean returns for a
			// long text is the padding, the shown tail up to there and "...":
			// one place is checked against Clean, the others are built.
			full := []rune(r.Clean(" " + tail))
			cut := func(k int) string { return pad[:MaxFieldRunes-k] + string(full[:k]) + "..." }
			mid := len(full) / 2
			if got := r.Clean(pad[:MaxFieldRunes-mid] + " " + tail); got != cut(mid) {
				t.Fatalf("Clean cuts to %q, built %q", got[MaxFieldRunes-mid:], cut(mid)[MaxFieldRunes-mid:])
			}
			for k := range len(full) {
				once := cut(k)
				if twice := r.Clean(once); twice != once {
					t.Fatalf("%d characters shown:\nonce  %q\ntwice %q", k, once[MaxFieldRunes-k:], twice[MaxFieldRunes-k:])
				}
			}
		})
	}
}

// A keyword inside an unquoted value does not scan the value again, and a chain
// of names or flags is followed once: the time for four times the text is
// compared with the time for the text, as for the extra patterns below.
func TestKeywordsInsideAValueRunInLinearTime(t *testing.T) {
	r := Default()
	for _, c := range []struct {
		name, head, unit, want string
		n                      int
	}{
		// Scanning each value again only shows against a long text.
		{"keywords inside a value", "password=", "a,pwd:", "password=[REDACTED]", 4000},
		{"chain of names", "", "pwd: ", "pwd: ", 1000},
		{"chain of flags", "", "--password\x00", "--password\x00", 1000},
		{"chain of array flags", "", `"--password",`, `"--password","[REDACTED]"`, 1000},
		{"commas of spaced arrays", "", `"--token" , "a",`, `"--token" , "[REDACTED]"`, 1000},
	} {
		t.Run(c.name, func(t *testing.T) {
			best := func(n int) time.Duration {
				text := c.head + strings.Repeat(c.unit, n)
				var min time.Duration
				for i := 0; i < 3; i++ {
					start := time.Now()
					got := r.Redact(text)
					d := time.Since(start)
					if !strings.HasPrefix(got, c.want) {
						t.Fatalf("n=%d: wrong result, %.80q", n, got)
					}
					if i == 0 || d < min {
						min = d
					}
				}
				return min
			}
			n := c.n
			small, large := best(n), best(4*n)
			if small < time.Millisecond {
				small = time.Millisecond
			}
			if ratio := float64(large) / float64(small); ratio > 10 {
				t.Errorf("%d took %v, %d took %v: ratio %.1f, linear is about 4", n, small, 4*n, large, ratio)
			}
		})
	}
}

func TestCleanBoundsTheLength(t *testing.T) {
	r := Default()
	long := strings.Repeat("é", MaxFieldRunes+500)
	got := r.Clean(long)
	if n := utf8.RuneCountInString(got); n != MaxFieldRunes+3 || !strings.HasSuffix(got, "...") {
		t.Errorf("%d runes, suffix %q", n, got[len(got)-5:])
	}
	exact := strings.Repeat("é", MaxFieldRunes)
	if got := r.Clean(exact); got != exact {
		t.Error("a field of exactly the limit was cut")
	}
	ascii := strings.Repeat("a", MaxFieldRunes+1)
	if got := r.Clean(ascii); got != strings.Repeat("a", MaxFieldRunes)+"..." {
		t.Errorf("ascii cut wrong: %d bytes", len(got))
	}
	if got := r.Clean(strings.Repeat("a", MaxFieldRunes)); len(got) != MaxFieldRunes {
		t.Error("an ascii field of exactly the limit was cut")
	}
}

func TestTokenPrefixFamilies(t *testing.T) {
	r := Default()
	var secrets []string
	for _, p := range []string{"AK" + "IA", "AS" + "IA", "AG" + "PA", "AI" + "DA", "AR" + "OA", "AN" + "PA", "AN" + "VA", "AI" + "PA"} {
		secrets = append(secrets, p+"ABCDEFGHIJKLMNOP")
	}
	for _, k := range "pousr" {
		secrets = append(secrets, "gh"+string(k)+"_"+strings.Repeat("a", 36))
	}
	for _, k := range "abeprs" {
		secrets = append(secrets, "xo"+"x"+string(k)+"-"+"1234567890abc")
	}
	for _, k := range []string{"sk", "rk"} {
		for _, e := range []string{"live", "test"} {
			secrets = append(secrets, k+"_"+e+"_"+strings.Repeat("Z9", 8))
		}
	}
	secrets = append(secrets, "tk_"+strings.Repeat("a", 40), "github"+"_pat_"+strings.Repeat("a", 82))
	for _, s := range secrets {
		if got := r.Redact("x " + s + " y"); got != "x [REDACTED] y" {
			t.Errorf("Redact(%q) = %q", s, got)
		}
	}
	// One character short of a token is not one.
	for _, s := range []string{"gh" + "p_" + strings.Repeat("a", 35), "tk_" + strings.Repeat("a", 28), "AK" + "IA" + "ABCDEFGHIJKLMNO", "xo" + "xb-123456789",
		"sk" + "_live_" + strings.Repeat("a", 15), "AI" + "za" + strings.Repeat("a", 34)} {
		if got := r.Redact(s); got != s {
			t.Errorf("Redact(%q) = %q, want it unchanged", s, got)
		}
	}
}

// A token with a long, specific prefix is a token whatever stands in front of
// it; a color sequence in front of any token leaves a letter that a word
// boundary counts as part of a word.
func TestTokensAfterGluedTextAndColorSequences(t *testing.T) {
	r := Default()
	specific := []string{fakeGitHub, fakeGHPAT, fakeGitLab, fakeSlack}
	for _, s := range specific {
		for _, front := range []string{"a", "Z", "7", "_", "x_", "word", "\x1b[31m", "\x1b[m"} {
			in := "k=" + front + s + " end"
			if got := r.Redact(in); strings.Contains(got, s[6:]) || !strings.HasSuffix(got, "[REDACTED] end") {
				t.Errorf("Redact(%q) = %q", in, got)
			}
		}
	}
	all := append([]string{fakeAWS, fakeNtfy, fakeGoogle, fakeStripe, fakeJWT, fakeSK, fakeSKAnt}, specific...)
	for _, s := range all {
		for _, seq := range []string{"\x1b[31m", "\x1b[0m", "\x1b[1;4;38;5;196m", "\x1b[m", "\x1b[?25h"} {
			in := "k=" + seq + s + " end"
			want := "k=" + seq + "[REDACTED] end"
			if got := r.Redact(in); got != want {
				t.Errorf("Redact(%q) = %q, want %q", in, got, want)
			}
		}
	}
}

// A keyword that starts right where the value of the one before it ended
// (the quote that closes a value is not consumed by the match) is found too.
// Redacting the result again would swallow more, so this is not a table case.
func TestKeywordRightBehindAQuotedValue(t *testing.T) {
	in := `authorization: "A"authorization: "B"`
	want := `authorization: [REDACTED]authorization: [REDACTED]`
	if got := Default().Redact(in); got != want {
		t.Errorf("Redact(%q) = %q, want %q", in, got, want)
	}
}

// More shapes left out, and these are as at the base of the CSI change: the
// rules for pass, pwd, NAME_KEY and flags take the character in front of the
// keyword into the match, so a second value that starts where the quoted first
// one ended is not found, and neither is a keyword behind U+017F or U+212A
// (letters that fold to s and k, so the rule counts them as part of a word).
// The first value is redacted; the output pins what is left.
func TestMoreShapesLeftOutOnPurpose(t *testing.T) {
	r := Default()
	for name, c := range map[string]struct{ in, want string }{
		"second pass behind a quoted first":     {`pass="A"pass="B"`, `pass=[REDACTED]pass="B"`},
		"second pwd behind a quoted first":      {`pwd="A"pwd="B"`, `pwd=[REDACTED]pwd="B"`},
		"second NAME_KEY behind a quoted first": {`DB_KEY="A"DB_KEY="B"`, `DB_KEY=[REDACTED]DB_KEY="B"`},
		"pass behind a long s":                  {"\u017fpass=hunter2", "\u017fpass=hunter2"},
		"pwd behind the Kelvin sign":            {"\u212apwd=hunter2", "\u212apwd=hunter2"},
		"flag behind a long s":                  {"\u017f--password hunter2", "\u017f--password hunter2"},
		// an unquoted value ends at white space
		"second word behind a name": {"password: two words", "password: [REDACTED] words"},
		// a quoted value of a keyword ends at its closing quote
		"text glued behind a quoted value": {`password="ab"cd`, `password=[REDACTED]cd`},
		"compact JSON behind a value":      {`password=a,"b":k3y`, `password=[REDACTED],"b":k3y`},
		// the quotes of an array inside a string are escaped
		"array inside a JSON string": {`{"cmd":"[\"--password\",\"k3y\"]"}`, `{"cmd":"[\"--password\",\"k3y\"]"}`},
		// more is taken than the secret
		"word behind empty names": {"PASSWORD= TOKEN= USER=bob x", "PASSWORD= [REDACTED] [REDACTED] x"},
		// a quoted header argument with unescaped quotes of the same kind inside
		"semicolon between quoted parameters": {`"Authorization: Digest username="bob";response="k3y""`, `"Authorization: [REDACTED]"k3y""`},
		"dotted name of a quoted parameter":   {`"Authorization: Digest app.id="q", response="k3y""`, `"Authorization: [REDACTED]"q", response="k3y""`},
		// the taken name is replaced, so nothing asks for what follows the NUL
		"NUL behind a name taken as a value": {"pwd: password=\x00k3y", "pwd: [REDACTED]\x00k3y"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := r.Redact(c.in); got != c.want {
				t.Errorf("Redact(%q) = %q, want %q (left out on purpose)", c.in, got, c.want)
			}
		})
	}
	// an extra pattern sees the text after the built-in rules
	t.Run("extra pattern whose context a built-in value takes", func(t *testing.T) {
		r, err := New([]string{`session: (\w+)`})
		if err != nil {
			t.Fatal(err)
		}
		for in, want := range map[string]string{
			"session: k3y":            "session: [REDACTED]",
			"password=a,session: k3y": "password=[REDACTED] k3y",
		} {
			if got := r.Redact(in); got != want {
				t.Errorf("Redact(%q) = %q, want %q", in, got, want)
			}
		}
	})
}

// Shapes the patterns leave out on purpose: each would cost false positives
// that a report of host output cannot afford, or cannot be told from text that
// is no secret. The list is in docs/okf/limit-known-limits.md.
func TestShapesLeftOutOnPurpose(t *testing.T) {
	r := Default()
	for name, in := range map[string]string{
		// a short or common prefix glued to a word or an underscore
		"aws key id after a letter":      "x" + fakeAWS,
		"aws key id after an underscore": "_" + fakeAWS,
		"aws key id after a digit":       "7" + fakeAWS,
		"sk key after a letter":          "desk-" + strings.Repeat("a", 30),
		"ntfy token after a letter":      "x" + fakeNtfy,
		"stripe key after a letter":      "task_live_" + strings.Repeat("a", 20),
		// a word character right behind a token
		"github token before an underscore": fakeGitHub + "_x",
		// user info that is a token alone, behind host text: it cannot be told
		// from an address in a list
		"token user info after host text and a space": "tcp://host token@host.example",
		"token user info after a comma and a space":   "tcp://host, token@host.example",
		// escape sequences that are not a CSI sequence
		"aws key id after ESC ( B":      "\x1b(B" + fakeAWS,
		"aws key id after ESC c":        "\x1bc" + fakeAWS,
		"aws key id after an 8-bit CSI": "\u009b31m" + fakeAWS,
		"aws key id after an open CSI":  "\x1b[31" + fakeAWS,
		"cookie after ESC ( B":          "\x1b(BCookie: sid=abcdef",
		"pass after an 8-bit CSI":       "\u009b31mpass=hunter2",
		// a flag value that starts with "-", behind a space, or behind a NUL
		// for a flag other than the password and passphrase ones
		"flag value with a dash behind a space": "--password -x",
		"token value with a dash behind a NUL":  "--token\x00-x",
		// two separators in a row, a newline, a NUL
		"user info after two hops":               "tcp://a b c:pw@host.example",
		"user info after a newline":              "tcp://a\nbob:s3cret@host.example",
		"user info after a NUL byte":             "tcp://a\x00bob:s3cret@host.example",
		"user info after a NUL byte and a space": "tcp://a\x00x bob:s3cret@host.example",
	} {
		t.Run(name, func(t *testing.T) {
			if got := r.Redact(in); got != in {
				t.Errorf("Redact(%q) = %q, want it unchanged (left out on purpose)", in, got)
			}
		})
	}
}

// TestAddressListEnds puts each character that ends an address list into each
// part of the list. The user:password behind it is a known limit; the rows hold
// the reach of the rule in Redact, so that a change of it is a decision. Clean
// escapes a NUL byte and a line break before the list rule runs, so a list runs
// on across them there.
func TestAddressListEnds(t *testing.T) {
	r := Default()
	inputs := []string{"tcp://h i c:d@e"} // two gaps and no word with an "@"
	for _, end := range []string{"\x00", "/", "?", "#", "\n"} {
		for _, list := range []string{
			"tcp://h%si x@y c:d@e",
			"tcp://h a%sx@y c:d@e",
			"tcp://h x@y%sz c:d@e",
			"tcp://h x@y c%sc:d@e",
			"tcp://h x@y c:d%sd@e",
		} {
			inputs = append(inputs, strings.Replace(list, "%s", end, 1))
		}
	}
	for _, in := range inputs {
		if got := r.Redact(in); !strings.Contains(got, "d@e") {
			t.Errorf("Redact(%q) = %q, want the list to end before its last entry", in, got)
		}
	}
	for _, end := range []string{"\x00", "\n"} {
		in := "tcp://h x@y" + end + "z c:d@e"
		if got := r.Clean(in); got != "tcp://[REDACTED]@e" {
			t.Errorf("Clean(%q) = %q, want the list to run on across the escaped character", in, got)
		}
	}
}

func TestSecretWordsInNames(t *testing.T) {
	r := Default()
	for _, name := range []string{"password", "passwd", "passphrase", "secret", "token", "api_key", "api-key", "apikey", "access_key", "access-key", "accesskey",
		"private_key", "private-key", "privatekey", "credential", "credentials", "my_PASSWORD", "x.secret", "Db-Token"} {
		for _, sep := range []string{"=", ": ", " = ", ":"} {
			in := "a " + name + sep + "v4lu3 b"
			if got := r.Redact(in); strings.Contains(got, "v4lu3") || !strings.Contains(got, "[REDACTED] b") {
				t.Errorf("Redact(%q) = %q", in, got)
			}
		}
	}
}

// Hostile text for the built-in patterns: long runs of what each pattern
// starts to match. RE2 does not backtrack, so these end quickly; the test
// pins that no pattern was written in a way that makes them quadratic enough
// to hit the test timeout, and that a secret at the end is still found.
func TestBuiltinPatternsOnAdversarialText(t *testing.T) {
	r := Default()
	for name, in := range map[string]struct {
		text   string
		secret bool // the text ends in a secret that must not survive
	}{
		// an odd number of quotes: the last one is never closed
		"unclosed quotes":     {strings.Repeat(`password="`, 5001) + "hunter2", true},
		"unclosed apostrophe": {strings.Repeat(`token='`, 5001) + "hunter2", true},
		"backslashes":         {`password="` + strings.Repeat(`\\`, 20000) + "hunter2", true},
		"cookies":             {strings.Repeat("cookie: ", 5000) + "hunter2", true},
		"pass names":          {strings.Repeat("pass=", 5000) + "hunter2", true},
		"env keys":            {strings.Repeat("a_key=", 5000) + "hunter2", true},
		"flags with NUL":      {strings.Repeat("--token\x00", 5000) + "hunter2", true},
		"urls":                {strings.Repeat("a://@", 5000), false},
		"user info, no @":     {"https://" + strings.Repeat("a:", 20000), false},
		"scheme hops":         {strings.Repeat("a:// b ", 5000) + "x", false},
		"address list":        {"tcp://h, " + strings.Repeat("a:hunter2@h, ", 5000), true},
		"scheme, hop, colon":  {strings.Repeat("a://b, c:", 5000), false},
		"control sequences":   {strings.Repeat("\x1b[", 20000) + fakeAWS, false},
		"long PEM headers":    {strings.Repeat("-----begin ", 5000), false},
		"comma run":           {"password=" + strings.Repeat("a,", 20000) + "hunter2", true},
		"separator run":       {"password=" + strings.Repeat(",;&", 15000) + "hunter2", true},
		"comma names":         {"password=" + strings.Repeat(",abc", 10000) + "hunter2", true},
		"NUL run":             {"--password" + strings.Repeat("\x00", 40000) + "hunter2", true},
		"NUL run, no value":   {"--token" + strings.Repeat("\x00", 40000), false},
		"header quotes":       {strings.Repeat(`"authorization: `, 3000) + "hunter2", true},
		"chain of names":      {strings.Repeat("pwd: ", 8000) + "hunter2", true},
		"chain of flags":      {strings.Repeat("--password\x00", 4000) + "hunter2", true},
		"quoted comma run":    {"password=" + strings.Repeat(`a,"b`, 10000) + "hunter2", true},
		"joined quotes":       {"--password " + strings.Repeat(`'a'\'`, 8000) + "hunter2", true},
	} {
		t.Run(name, func(t *testing.T) {
			if out := r.Redact(in.text); in.secret && strings.Contains(out, "hunter2") {
				t.Errorf("secret survived: %.80q", out)
			}
		})
	}
}

func TestRedactingTwiceChangesNothing(t *testing.T) {
	r := Default()
	for _, in := range []string{
		`password="a\"bc" next`, "Cookie: a=b\nSet-Cookie: c=d", "https://u:p@ss@host/x", "DB_PASS=x pwd=y SECRET_KEY=z",
		`password="unclosed`, "--token\x00abc", "-----begin private key-----\nabc", "s" + "k-" + strings.Repeat("a", 30),
	} {
		once := r.Redact(in)
		if twice := r.Redact(once); twice != once {
			t.Errorf("Redact(%q) = %q, again %q", in, once, twice)
		}
	}
}
