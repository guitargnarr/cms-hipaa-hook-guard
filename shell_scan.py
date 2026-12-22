"""Static reader for shell command text: which programs it starts and which hosts they are given.

Nothing here runs a command, opens a file or resolves a name. Where the text does not show the
answer (a variable as the destination, a script piped into sh), the scan records the command as
unresolved and guard.py denies it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MAX_DEPTH = 12
MAX_CHARS = 200_000

# Browsers accept `https:/host` and `https:host`, so web schemes match with fewer than two slashes.
URL_RE = re.compile(r"(?:(?<![a-z0-9+.-])(?:https?|wss?|ftps?):/{0,2}(?=[\w\[])|[a-z][a-z0-9+.-]*://)[^\s'\"<>]+", re.IGNORECASE)
_SCHEME_RE = re.compile(r"^([a-z][a-z0-9+.-]*)://", re.IGNORECASE)
_HOST_RE = re.compile(r"^(?:[a-z0-9_]+(?:-+[a-z0-9_]+)*)(?:\.[a-z0-9_]+(?:-+[a-z0-9_]+)*)*$")
_IPV6_RE = re.compile(r"^[0-9a-f:.]+$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|$)")
_STDIN_RE = re.compile(r"^(?:-|/dev/stdin|/dev/fd/\d+|/proc/self/fd/\d+)$")
_DEV_NET_RE = re.compile(r"/dev/(?:tcp|udp)/([^/\s'\"]*)", re.IGNORECASE)


def host_of(url: str) -> str | None:
    """Host of a URL or bare host, or None if two URL parsers could disagree about it.

    A backslash, a percent escape or a shell expansion in the authority is refused, because
    urllib, curl and browsers do not read those the same way.
    """
    text = url.strip()
    match = _SCHEME_RE.match(text)
    rest = text[match.end():] if match else text
    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if not authority or re.search(r"[\\$`\s{}*%]", authority):
        return None
    hostport = authority.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        host = hostport[1:].partition("]")[0].lower()
        return host if _IPV6_RE.match(host) else None
    host, _, port = hostport.partition(":")
    host = host.rstrip(".").lower()
    if port and not port.isdigit():
        return None
    return host if _HOST_RE.match(host) else None


# --- Lexer ---------------------------------------------------------------------------------------


class ShellParseError(ValueError):
    pass


@dataclass
class Word:
    text: str = ""  # quotes removed; an expansion is kept as "$NAME" or "$()"
    quoted: bool = False
    unquoted_expansion: bool = False  # the shell may split this into several words
    glob: bool = False
    expansions: set[str] = field(default_factory=set)


@dataclass
class Command:
    words: list[Word] = field(default_factory=list)
    redirects: list[Word] = field(default_factory=list)
    stdin_text: list[Word] = field(default_factory=list)  # heredocs and herestrings
    piped: bool = False
    upstream: Command | None = None


_ANSI = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}


class _Lexer:
    def __init__(self, text: str) -> None:
        self.s = text
        self.i = 0
        self.commands: list[Command] = []
        self.pending: list[tuple[Command, str, bool, bool]] = []
        self.depth = 0
        self.unclosed = False

    def peek(self, n: int = 0) -> str:
        j = self.i + n
        return self.s[j] if j < len(self.s) else ""

    def parse(self, until: str = "") -> None:
        """Collect simple commands up to an unmatched `until` character."""
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ShellParseError("nested too deeply")
        outer_pending, self.pending = self.pending, []
        cur, parens = Command(), 0
        prev: Command | None = None

        def close(pipe: bool) -> None:
            nonlocal cur, prev
            if cur.words or cur.redirects or cur.stdin_text:
                self.commands.append(cur)
                prev = cur
            else:
                prev = None
            cur = Command(piped=pipe, upstream=prev if pipe else None)

        while self.i < len(self.s):
            c = self.peek()
            if c == "\\" and self.peek(1) == "\n":
                self.i += 2
            elif c in " \t\r":
                self.i += 1
            elif c == "\n":
                self.i += 1
                still_piped = cur.piped and not cur.words
                if not still_piped:
                    close(False)
                self._read_heredocs()
            elif c == "#":
                while self.i < len(self.s) and self.peek() != "\n":
                    self.i += 1
            elif c == ")" and parens == 0 and until == ")":
                self.i += 1
                close(False)
                self._end(outer_pending)
                return
            elif c in ";&|()":
                if c == "&" and self.peek(1) == ">":
                    self._redirect(cur)
                    continue
                if c == "(" and self.peek(1) == "(" and not cur.words:
                    end = self._arith_end(self.i + 2)
                    if end:
                        self._scan_expansions(self.s[self.i + 2 : end - 2])
                        self.i = end
                        cur.words.append(Word("true"))
                        continue
                if c == "(":
                    parens += 1
                if c == ")":
                    parens -= 1
                pipe = c == "|" and self.peek(1) != "|"
                self.i += 1
                if (c, self.peek()) in {("&", "&"), ("|", "|"), ("|", "&"), (";", ";"), (";", "&")}:
                    self.i += 1
                close(pipe)
            elif c in "<>" and self.peek(1) != "(":
                self._redirect(cur)
            else:
                word = self._word()
                if self.peek() in ("<", ">") and self.peek(1) != "(" and re.fullmatch(r"\d+|\{\w+\}", word.text):
                    continue  # file descriptor number in front of a redirect
                cur.words.append(word)
        if until:
            raise ShellParseError(f"missing {until}")
        close(False)
        self._end(outer_pending)

    def _end(self, outer_pending: list) -> None:
        if self.pending:
            raise ShellParseError("heredoc without a body")
        self.pending = outer_pending
        self.depth -= 1

    def _redirect(self, cur: Command) -> None:
        match = re.compile(r"<<<|<<-|<<|<>|<&|<|&>>|&>|>>|>&|>\||>").match(self.s, self.i)
        assert match
        op = match.group(0)
        self.i = match.end()
        while self.peek() in (" ", "\t"):
            self.i += 1
        word = self._word()
        if op in ("<<", "<<-"):
            self.pending.append((cur, word.text, op == "<<-", word.quoted))
        elif op == "<<<":
            cur.stdin_text.append(word)
        else:
            cur.redirects.append(word)

    def _read_heredocs(self) -> None:
        for cmd, delimiter, strip_tabs, quoted in self.pending:
            body: list[str] = []
            while self.i < len(self.s):
                end = self.s.find("\n", self.i)
                line = self.s[self.i :] if end < 0 else self.s[self.i : end]
                self.i = len(self.s) if end < 0 else end + 1
                if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                    break
                body.append(line)
            text = "\n".join(body)
            word = Word(text, quoted=True)
            if not quoted:
                word.expansions = self._scan_expansions(text)
            cmd.stdin_text.append(word)
        self.pending = []

    def _scan_expansions(self, text: str) -> set[str]:
        """Find command substitutions in text the shell treats like a double-quoted string."""
        sub = _Lexer(text)
        sub.commands, sub.depth = self.commands, self.depth
        word = Word()
        while sub.i < len(text):
            if sub.peek() == "\\":
                sub.i += 2
            elif sub.peek() in "$`":
                sub._expansion(word, quoted=True)
            else:
                sub.i += 1
        return word.expansions

    def _arith_end(self, start: int) -> int:
        """Index after the `))` that closes an arithmetic block opened before start, or 0."""
        if self.unclosed:
            return 0
        level = 0
        for j in range(start, len(self.s)):
            if self.s[j] == "(":
                level += 1
            elif self.s[j] == ")":
                if level == 0:
                    return j + 2 if self.s[j + 1 : j + 2] == ")" else 0
                level -= 1
        self.unclosed = True  # do not rescan to the end for every later "(("
        return 0

    def _word(self) -> Word:
        w = Word()
        start = self.i
        while self.i < len(self.s):
            c = self.peek()
            if c in "<>" and self.peek(1) == "(" and self.i == start:
                self.i += 2
                self.parse(")")
                w.text += "$()"
                w.expansions.add("<(")
            elif c in " \t\r\n;&|()<>":
                break
            elif c == "\\":
                if self.peek(1) != "\n":
                    w.text += self.peek(1)
                    w.quoted = True
                self.i += 2
            elif c == "'":
                end = self.s.find("'", self.i + 1)
                if end < 0:
                    raise ShellParseError("unclosed quote")
                w.text += self.s[self.i + 1 : end]
                w.quoted = True
                self.i = end + 1
            elif c == '"':
                self.i += 1
                self._double_quoted(w)
            elif c == "$" and self.peek(1) == "'":
                self.i += 2
                self._ansi_c(w)
            elif c == "$" and self.peek(1) == '"':
                self.i += 1
            elif c in "$`":
                self._expansion(w, quoted=False)
            else:
                if c in "*?[":
                    w.glob = True
                w.text += c
                self.i += 1
        return w

    def _double_quoted(self, w: Word) -> None:
        w.quoted = True
        while self.i < len(self.s):
            c = self.peek()
            if c == '"':
                self.i += 1
                return
            if c == "\\":
                nxt = self.peek(1)
                if nxt != "\n":
                    w.text += nxt if nxt in '"\\$`' else c + nxt
                self.i += 2
            elif c in "$`":
                self._expansion(w, quoted=True)
            else:
                w.text += c
                self.i += 1
        raise ShellParseError("unclosed quote")

    def _ansi_c(self, w: Word) -> None:
        w.quoted = True
        pattern = re.compile(r"\\x([0-9a-fA-F]{1,2})|\\[uU]([0-9a-fA-F]{1,8})|\\([0-7]{1,3})|\\(.)|([^\\'])", re.DOTALL)
        while self.i < len(self.s):
            if self.peek() == "'":
                self.i += 1
                return
            match = pattern.match(self.s, self.i)
            if not match:
                break
            hexa, uni, octal, esc, plain = match.groups()
            if hexa or uni:
                w.text += chr(min(int(hexa or uni, 16), 0x10FFFF))
            elif octal:
                w.text += chr(int(octal, 8) & 0xFF)
            else:
                w.text += plain or _ANSI.get(esc, esc)
            self.i = match.end()
        raise ShellParseError("unclosed quote")

    def _expansion(self, w: Word, quoted: bool) -> None:
        """Read one `$...` or backtick expansion at the cursor."""
        if self.peek() == "`":
            end = self.i + 1
            while end < len(self.s) and self.s[end] != "`":
                end += 2 if self.s[end] == "\\" else 1
            if end >= len(self.s):
                raise ShellParseError("unclosed backtick")
            sub = _Lexer(re.sub(r"\\([`$\\])", r"\1", self.s[self.i + 1 : end]))
            sub.commands, sub.depth = self.commands, self.depth
            sub.parse()
            self.i = end + 1
            name = "$("
            w.text += "$()"
        elif self.s.startswith("$((", self.i) and self._arith_end(self.i + 3):
            end = self._arith_end(self.i + 3)
            self._scan_expansions(self.s[self.i + 3 : end - 2])
            self.i = end
            w.text += "0"  # a number, whatever it works out to
            return
        elif self.peek(1) == "(":
            self.i += 2
            self.parse(")")
            name = "$("
            w.text += "$()"
        elif self.peek(1) == "{":
            level, end = 1, self.i + 2
            while end < len(self.s) and level:
                if self.s[end] == "\\":
                    end += 1
                elif self.s[end] in "{}":
                    level += 1 if self.s[end] == "{" else -1
                end += 1
            if level:
                raise ShellParseError("unclosed ${")
            body = self.s[self.i + 2 : end - 1]
            self._scan_expansions(body)
            self.i = end
            name = body if re.fullmatch(r"\w+", body) else "${"
            w.text += f"${body}" if name == body else "${}"
        else:
            match = re.compile(r"\$(\w+|[@*#?$!-])").match(self.s, self.i)
            if not match:
                w.text += "$"
                self.i += 1
                return
            name = match.group(1)
            w.text += f"${name}"
            self.i = match.end()
        w.expansions.add(name)
        if not quoted:
            w.unquoted_expansion = True


def parse(text: str) -> list[Command]:
    """Every simple command in text, including those inside substitutions and subshells."""
    lexer = _Lexer(text)
    lexer.parse()
    if lexer.i < len(lexer.s):
        raise ShellParseError("unexpected )")
    return lexer.commands


# --- Program tables --------------------------------------------------------------------------------

_RESERVED = {"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "time", "coproc", "function", "esac"}
_ASSIGN_RE = re.compile(r"^[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=")
_PROXY_VAR_RE = re.compile(r"(?i)^(?:https?|ftp|all|rsync)_proxy$")
# Variables whose value another program runs as a command.
_EXEC_VAR_RE = re.compile(r"COMMAND|PAGER|EDITOR|VISUAL|_SSH|_DIFF|ASKPASS|LESSOPEN|_ENV$|^ENV$|_RSH$")

# Program -> (options that take a value, leading operands to skip before the wrapped command)
_WRAPPERS: dict[str, tuple[str, int]] = {
    "sudo": ("-u -g -h -p -C -T -U -R -D -r -t --user --group --host --chdir", 0),
    "doas": ("-u -C", 0),
    "env": ("-u -C --unset --chdir", 0),
    "nohup": ("", 0),
    "timeout": ("-k -s --kill-after --signal", 1),
    "gtimeout": ("-k -s --kill-after --signal", 1),
    "nice": ("-n --adjustment", 0),
    "ionice": ("-c -n -p", 0),
    "stdbuf": ("-i -o -e", 0),
    "command": ("", 0),
    "builtin": ("", 0),
    "exec": ("-a", 0),
    "setsid": ("", 0),
    "caffeinate": ("-t -w", 0),
    "noglob": ("", 0),
    "nocorrect": ("", 0),
    "-": ("", 0),
    "busybox": ("", 0),
    "gtime": ("-f -o", 0),
    "arch": ("-e", 0),
    "xargs": ("-I -n -P -L -s -d -E -a -J -R --max-args --max-procs --replace --delimiter --arg-file --max-lines", 0),
}
_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "ash", "csh", "tcsh", "rbash"}
_CODE_FLAGS = {  # interpreter -> flags whose value is program text
    "python": "c", "node": "ep", "nodejs": "ep", "bun": "ep", "deno": "", "perl": "eE", "ruby": "e",
    "php": "rBR", "osascript": "e", "lua": "e", "rscript": "e", "tclsh": "",
}  # fmt: skip
_CODE_LONG = {"--eval", "--print", "--command", "eval"}
_AWK = {"awk", "gawk", "mawk", "nawk"}
_CODE_NET_RE = re.compile(
    r"\b(?:urllib|requests|httpx|aiohttp|http\.client|httplib2?|socket|smtplib|ftplib|telnetlib|paramiko|websockets?|"
    r"webbrowser|xmlrpc|open_connection|pycurl|fetch\s*\(|XMLHttpRequest|axios|undici|node:(?:https?|net|dgram|tls|dns)|"
    r"require\(\s*['\"](?:https?|net|dgram|tls|dns)['\"]|https?\.(?:get|request)|net\.connect|Net::\w+|LWP|IO::Socket\w*|TCPSocket|"
    r"open-uri|curl_exec|curl_init|fsockopen|Deno\.connect|Bun\.connect)",
    re.IGNORECASE,
)
_QUOTED_HOST_RE = re.compile(r"['\"]((?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?['\"]", re.IGNORECASE)
_DATA_FILE_RE = re.compile(r"\.(?:json|jsonl|csv|tsv|txt|ya?ml|xml|html?|pdf|log|toml|ini|xlsx?|js|ts)$", re.IGNORECASE)

# Options that take a value which is not a destination. Any option not listed is treated as a flag,
# so an unlisted option's value is read as a destination and denied unless it is an approved host.
_CURL_SHORT = "oHdXuAeFTbcmwrCEDyYzQtPU"
_CURL_LONG = {
    "output", "output-dir", "header", "proxy-header", "data", "data-ascii", "data-binary", "data-raw", "data-urlencode",
    "json", "request", "user", "user-agent", "referer", "form", "form-string", "upload-file", "cookie", "cookie-jar",
    "max-time", "connect-timeout", "write-out", "range", "continue-at", "cert", "key", "cacert", "capath", "cert-type",
    "key-type", "dump-header", "retry", "retry-delay", "retry-max-time", "limit-rate", "max-redirs", "max-filesize",
    "speed-limit", "speed-time", "time-cond", "ciphers", "oauth2-bearer", "url-query", "stderr", "trace", "trace-ascii",
    "keepalive-time", "expect100-timeout", "parallel-max", "create-file-mode", "interface", "local-port", "pass",
}  # fmt: skip
_CURL_DEST = {"url", "proxy", "preproxy", "socks4", "socks4a", "socks5", "socks5-hostname", "doh-url", "proxy1.0"}
_CURL_OPAQUE = {"config", "resolve", "connect-to", "dns-servers", "unix-socket", "abstract-unix-socket", "variable"}
_WGET_SHORT = "OPoatTwQUeADRXIl"
_WGET_LONG = {
    "output-document", "directory-prefix", "output-file", "append-output", "tries", "timeout", "wait", "quota", "header",
    "user-agent", "user", "password", "post-data", "post-file", "method", "body-data", "body-file", "referer", "level",
    "load-cookies", "save-cookies", "ca-certificate", "accept", "reject", "limit-rate", "connect-timeout", "read-timeout",
}  # fmt: skip
_SSH_VALUE = set("BbcDEeFIiJLlmOoPpQRSWw")
_SSH_FLAG = set("46AaCfGgKkMNnqrsTtVvXxYy")
_GIT_GLOBAL_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"}
_GIT_SUB_VALUE = {"-b", "--branch", "--depth", "-o", "--origin", "-j", "--jobs", "--reference", "--filter", "--shallow-since", "-c", "--config", "--template"}
_HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}
_INFO_FLAGS = {"--version", "--help", "-V", "-h", "version", "help"}
# Network tools that are also ordinary words, so they only count at the start of a nested command.
_ALSO_WORDS = {"http", "https", "host", "mail", "ftp"}
_CODE_EXEC_RE = re.compile(r"system|exec|popen|spawn|subprocess|do shell script|`|%x", re.IGNORECASE)
# Programs whose arguments may name a network tool without running it.
_NAMES_ONLY = {"brew", "apt", "apt-get", "yum", "dnf", "apk", "pip", "pip3"}


def program_name(text: str) -> str:
    name = text.rstrip("/").rsplit("/", 1)[-1].lower().lstrip("=")
    name = name.removesuffix(".exe")
    return "python" if re.fullmatch(r"pythonw?[\d.]*|pypy[\d.]*", name) else name


# --- Scan ------------------------------------------------------------------------------------------


@dataclass
class Scan:
    """What a command string shows about the network."""

    outbound: bool = False
    hosts: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    commands: list[Command] = field(default_factory=list)
    code: list[str] = field(default_factory=list)  # program text handed to an interpreter


class Scanner:
    def __init__(self, network_tools: set[str], network_subcommands: dict[str, list[str]], local_programs: set[str]) -> None:
        self.net = network_tools
        self.subs = {tool: [s.split() for s in subs] for tool, subs in network_subcommands.items()}
        self.local = local_programs
        plain = "|".join(re.escape(t) for t in sorted(self.net - _ALSO_WORDS))
        words = "|".join(re.escape(t) for t in sorted(self.net & _ALSO_WORDS)) or "(?!)"
        self.embedded_re = re.compile(rf"(?:^|[\s;|&(!'\"=/`])((?:{plain})\s.*)|(?:^|[;|&(!])\s*((?:{words})\s.*)", re.IGNORECASE | re.DOTALL)
        self.code_tool_re = re.compile(rf"(?<![\w.])(?:{plain})(?![\w.])", re.IGNORECASE)
        self.out = Scan()
        self.depth = 0
        self.assigned: set[str] = set()

    # recording

    def _unresolved(self, why: str) -> None:
        self.out.outbound = True
        if why not in self.out.unresolved:
            self.out.unresolved.append(why)

    def _dest(self, text: str, tool: str) -> None:
        self.out.outbound = True
        host = host_of(text)
        if host is None:
            self._unresolved(f"the destination given to {tool} is not a plain host name")
        else:
            self.out.hosts.append(host)

    def _urls(self, text: str, tool: str) -> bool:
        found = False
        for match in URL_RE.finditer(text):
            url = match.group(0).rstrip(".,;:)]}")
            if not url.lower().startswith("file:"):
                self._dest(url, tool)
                found = True
        return found

    # entry points

    def scan(self, text: str) -> Scan:
        self._shell(text)
        return self.out

    def _shell(self, text: str) -> None:
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH or len(text) > MAX_CHARS:
                raise ShellParseError("nested too deeply or too long")
            commands = parse(text)
        except ShellParseError as exc:
            self._unresolved(f"the command could not be read as shell ({exc})")
            self.depth -= 1
            return
        self.out.commands.extend(commands)
        for cmd in commands:
            for w in cmd.words:
                if _ASSIGN_RE.match(w.text):
                    self.assigned.add(re.split(r"[\[+=]", w.text, maxsplit=1)[0])
        for cmd in commands:
            for w in [*cmd.redirects, *cmd.words]:
                for match in _DEV_NET_RE.finditer(w.text):
                    self._dest(match.group(1), "/dev/tcp")
            self._command(cmd.words, cmd)
        self.depth -= 1

    def _tainted(self, w: Word) -> bool:
        """True if this call itself decides what the expansion holds."""
        return bool(w.expansions & {"$(", "<(", "${"}) or bool(w.expansions & self.assigned)

    def _script(self, words: list[Word], who: str) -> None:
        text = " ".join(w.text for w in words)
        if any(self._tainted(w) for w in words) or re.fullmatch(r"\s*\$\S*\s*", text):
            self._unresolved(f"the script given to {who} is built at run time")
        self._shell(text)

    # one simple command

    def _command(self, words: list[Word], cmd: Command, appended: bool = False) -> None:
        words = list(words)
        while words and words[0].text in _RESERVED and not words[0].quoted:
            words.pop(0)
        while words and _ASSIGN_RE.match(words[0].text):
            self._assignment(words.pop(0))
        if not words:
            return
        head, args = words[0], words[1:]
        if head.text in {"for", "select", "case"} and not head.quoted:
            return
        if self._hidden_name(head):
            self._unresolved("the program name is not visible in the command")
            return
        name = program_name(head.text)

        if name in _WRAPPERS:
            self._wrapper(name, args, cmd, appended)
        elif name in _SHELLS:
            self._shell_program(name, args, cmd, appended)
        elif name == "eval":
            self._script(args, "eval")
        elif name in {"source", "."}:
            if any(self._tainted(w) for w in args):
                self._unresolved("the script given to source is built at run time")
            elif args and _STDIN_RE.match(args[0].text):
                self._stdin_script(name, cmd)
        elif name == "trap" and args:
            self._script(args[:1], "trap")
        elif name == "alias":
            for w in args:
                self._script([Word(w.text.partition("=")[2], expansions=w.expansions)], "alias")
        elif name in {"export", "declare", "typeset", "local", "readonly"}:
            for w in args:
                if _ASSIGN_RE.match(w.text):
                    self._assignment(w)
        elif name == "find":
            self._find(args, cmd)
        elif name == "git":
            self._git(args)
        elif name in self.net:
            self._network(name, args, appended)
        elif name in _CODE_FLAGS or name in _AWK:
            self._interpreter(name, args, cmd)
        elif name in self.subs and self._subcommand(name, args):
            if not any([self._urls(w.text, name) for w in args]):
                self._unresolved(f"{name} does not show its destination")
        elif name not in self.local:
            self._other(name, args, cmd)
        elif name == "sed":
            for w in args:
                match = re.search(r"(?:^|[;{\n/\d$])\s*e\s+(.+)", w.text, re.DOTALL)
                if match:
                    self._embedded(match.group(1))

    def _hidden_name(self, w: Word) -> bool:
        if w.text in {"[", "[["}:
            return False
        base = w.text.rsplit("/", 1)[-1]
        if w.glob or "$" in base or re.search(r"\{.*,.*\}", w.text) and not w.quoted:
            return True
        return w.unquoted_expansion and (self._tainted(w) or not w.expansions <= {"HOME", "PWD", "VIRTUAL_ENV", "CLAUDE_PROJECT_DIR"})

    def _assignment(self, word: Word) -> None:
        name, _, value = word.text.partition("=")
        if _PROXY_VAR_RE.match(name) and value:
            self._dest(value, name)
        elif _EXEC_VAR_RE.search(name):
            if self._tainted(word):
                self._unresolved(f"{name} runs a command built at run time")
            self._embedded(value)

    def _embedded(self, text: str) -> None:
        """Scan from the first network tool named inside a longer string."""
        nested = self._nested_tool(text)
        if nested:
            self._shell(nested)
        else:
            self._urls(text, "a nested command")

    def _nested_tool(self, text: str) -> str | None:
        match = self.embedded_re.search(text)
        return (match.group(1) or match.group(2)).rstrip("'\")") if match else None

    def _wrapper(self, name: str, args: list[Word], cmd: Command, appended: bool) -> None:
        takes_value, skip = set(_WRAPPERS[name][0].split()), _WRAPPERS[name][1]
        i = 0
        while i < len(args):
            text = args[i].text
            if name == "env" and text.startswith(("-S", "--split-string")):
                self._script([Word(re.sub(r"^(-S|--split-string)=?", "", text)), *args[i + 1 :]], name)
                return
            if name == "command" and text in {"-v", "-V"}:
                return
            if text == "--":
                i += 1
                break
            if text.startswith("-") and len(text) > 1:
                i += 2 if text in takes_value else 1
            elif name == "env" and _ASSIGN_RE.match(text):
                self._assignment(args[i])
                i += 1
            elif skip:
                skip -= 1
                i += 1
            else:
                break
        self._command(args[i:], cmd, appended or name == "xargs")

    def _shell_program(self, name: str, args: list[Word], cmd: Command, appended: bool) -> None:
        i = 0
        while i < len(args) and args[i].text.startswith(("-", "+")) and len(args[i].text) > 1:
            text = args[i].text
            if text in {"--rcfile", "--init-file", "-o", "+o", "-O", "+O"}:
                i += 2
                continue
            i += 1
            if not text.startswith("--") and "c" in text[1:]:
                while i < len(args) and args[i].text.startswith("-"):
                    i += 1
                self._script(args[i : i + 1], name)
                return
            if "s" in text[1:] and not text.startswith("--"):
                args = args[:i]
        if appended and not args[i:]:
            self._unresolved(f"the script given to {name} arrives at run time")
        elif args[i:] and not _STDIN_RE.match(args[i].text):
            if self._tainted(args[i]):
                self._unresolved(f"the script given to {name} is built at run time")
        else:
            self._stdin_script(name, cmd)

    def _stdin_script(self, name: str, cmd: Command) -> None:
        """A shell reading its script from a heredoc, a herestring or a pipe."""
        if cmd.stdin_text:
            for body in cmd.stdin_text:
                self._script([body], name)
        elif cmd.piped:
            texts = self._piped_text(cmd)
            if texts is None:
                self._unresolved(f"the script piped into {name} is not visible")
            else:
                self._script(texts, name)

    @staticmethod
    def _piped_text(cmd: Command) -> list[Word] | None:
        """Literal text that echo, printf or `cat <<EOF` pipes into cmd, or None."""
        up = cmd.upstream
        if up is None or not up.words:
            return None
        name = program_name(up.words[0].text)
        if name == "cat" and up.stdin_text:
            return up.stdin_text
        if name not in {"echo", "printf"} or up.words[0].expansions:
            return None
        return [
            Word(w.text.replace("\\n", "\n"), expansions=w.expansions)
            for w in up.words[1:]
            if not (name == "echo" and re.fullmatch(r"-[neE]+", w.text))
        ]

    def _find(self, args: list[Word], cmd: Command) -> None:
        texts = [w.text for w in args]
        for i, text in enumerate(texts):
            if text in {"-exec", "-execdir", "-ok", "-okdir"}:
                end = next((j for j in range(i + 1, len(texts)) if texts[j] in {";", "+"}), len(texts))
                self._command(args[i + 1 : end], cmd)

    def _interpreter(self, name: str, args: list[Word], cmd: Command) -> None:
        code: list[str] = []
        operands: list[Word] = []
        has_program = False
        flags = _CODE_FLAGS.get(name, "")
        i = 0
        while i < len(args):
            text = args[i].text
            match = re.match(rf"^-[A-Za-z0-9]*?[{flags}](.*)$", text, re.DOTALL) if flags and not text.startswith("--") else None
            if name in _AWK and text not in {"-F", "-v", "-f"} and not text.startswith("-"):
                code.append(text)
                has_program = True
            elif match and not operands:
                has_program = True
                if match.group(1):
                    code.append(match.group(1))
                elif i + 1 < len(args):
                    i += 1
                    if self._tainted(args[i]):
                        self._unresolved(f"the program given to {name} is built at run time")
                    code.append(args[i].text)
            elif text in _CODE_LONG and not operands and i + 1 < len(args):
                has_program = True
                i += 1
                code.append(args[i].text)
            else:
                if not text.startswith("-") or text == "-":
                    operands.append(args[i])
                else:
                    code.append(text)  # for example perl -MIO::Socket
                self._urls(text, name)
            i += 1
        if not has_program and (not operands or operands[0].text == "-"):
            if cmd.stdin_text:
                code.extend(w.text for w in cmd.stdin_text)
            elif cmd.piped:
                piped = self._piped_text(cmd)
                if piped is None:
                    self._unresolved(f"the program piped into {name} is not visible")
                else:
                    code.extend(w.text for w in piped)
        self.out.code.extend(code)
        for text in code:
            self._code(name, text)

    def _code(self, name: str, text: str) -> None:
        if name in _AWK:
            if re.search(r"/inet[46]?/", text):
                self._unresolved("awk opens a network connection")
            elif re.search(r"system\s*\(|\|\s*&?\s*\"|\"\s*\|", text):
                self._embedded(text)
            return
        found = self._urls(text, name)
        starts_tool = bool(_CODE_EXEC_RE.search(text) and self.code_tool_re.search(text))
        if starts_tool and self._nested_tool(text):
            self._embedded(text)
            found = True
        if not starts_tool and not _CODE_NET_RE.search(text):
            return
        for match in _QUOTED_HOST_RE.finditer(text):
            if not _DATA_FILE_RE.search(match.group(1)):
                self._dest(match.group(1), name)
                found = True
        if not found:
            self._unresolved(f"the {name} code opens a connection without a visible host")

    def _subcommand(self, name: str, args: list[Word]) -> bool:
        operands = [w.text.lower() for w in args if not w.text.startswith("-")]
        return any(operands[: len(sub)] == sub for sub in self.subs.get(name, []))

    def _git(self, args: list[Word]) -> None:
        i = 0
        while i < len(args) and args[i].text.startswith("-"):
            if args[i].text == "-c" and i + 1 < len(args):
                self._git_config(args[i + 1].text)
            i += 2 if args[i].text in _GIT_GLOBAL_VALUE else 1
        rest = args[i:]
        if not rest:
            return
        if "$" in rest[0].text:
            self._unresolved("the git subcommand is not visible")
            return
        sub, tail = rest[0].text, rest[1:]
        for j, w in enumerate(tail):
            if sub == "config" and w.text.startswith("!"):
                self._shell(w.text[1:])
            if sub == "rebase" and w.text in {"-x", "--exec"} and j + 1 < len(tail):
                self._shell(tail[j + 1].text)
            if w.text.startswith(("--upload", "--receive", "--exec=")) and "=" in w.text:
                self._shell(w.text.partition("=")[2])
            if sub == "archive" and w.text.startswith("--remote="):
                self._dest(w.text.partition("=")[2], "git")
        if (sub, tail[0].text if tail else "") in {("bisect", "run"), ("submodule", "foreach")}:
            self._command(tail[1:], Command()) if len(tail) > 2 else self._script(tail[1:], "git")
            return
        if not self._subcommand("git", rest):
            return
        operands, j = [], 0
        while j < len(tail):
            if tail[j].text.startswith("-"):
                if tail[j].text.startswith("--repo="):
                    operands.append(Word(tail[j].text.partition("=")[2]))
                j += 2 if tail[j].text in _GIT_SUB_VALUE else 1
            else:
                operands.append(tail[j])
                j += 1
        remote = operands[0] if operands else None
        for w in operands:
            self._urls(w.text, "git")
        if remote is None or not _SCHEME_RE.match(remote.text):
            scp = re.match(r"^(?:[^/:@]+@)?([^/:]+):(?!//)", remote.text) if remote else None
            if scp:
                self._dest(scp.group(1), "git")
            elif remote is None or not re.match(r"^(?:\.{1,2}(?:/|$)|/)", remote.text):
                self._unresolved("git names a remote, not a host")

    def _git_config(self, setting: str) -> None:
        key, _, value = setting.partition("=")
        if key.lower().startswith("url.") or key.lower() == "core.hookspath":
            self._unresolved("a git setting changes the destination or the hooks")
        elif key.lower().endswith(".proxy") and value:
            self._dest(value, "git")
        else:
            self._embedded(value)

    def _other(self, name: str, args: list[Word], cmd: Command) -> None:
        """A program with no entry in the policy: read its arguments and input for hosts and nested commands."""
        for text in [w.text for w in cmd.stdin_text or (self._piped_text(cmd) if cmd.piped else None) or []]:
            nested = self._nested_tool(text)
            if nested:
                self._shell(nested)
        for i, w in enumerate(args):
            self._urls(w.text, name)
            if re.search(r"\s", w.text):
                nested = self._nested_tool(w.text)
                if nested:
                    self._shell(nested)
            elif name not in _NAMES_ONLY and program_name(w.text) in self.net:
                tail = args[i + 1 :]
                if any(_SCHEME_RE.match(t.text) or _IPV4_RE.match(t.text) or "$" in t.text or host_of(t.text) and "." in t.text for t in tail):
                    self._command(args[i:], cmd)
            elif program_name(w.text) in _SHELLS and i + 1 < len(args) and args[i + 1].text.startswith("-"):
                self._command(args[i:], cmd)

    # programs that open connections

    def _network(self, name: str, args: list[Word], appended: bool) -> None:
        if args and all(w.text in _INFO_FLAGS for w in args):
            return
        if name == "openssl":
            self._openssl(args)
            return
        self.out.outbound = True
        if appended:
            self._unresolved(f"{name} gets arguments at run time")
        if any(w.unquoted_expansion and (self._tainted(w) or not w.expansions <= {"HOME", "PWD"}) for w in args):
            self._unresolved(f"an unquoted expansion can add a destination to {name}")
        handler = getattr(self, f"_net_{name.replace('-', '_')}", None)
        before = len(self.out.hosts) + len(self.out.unresolved)
        if handler:
            handler(args)
        elif name in {"nc", "ncat", "netcat", "telnet", "ftp", "tftp", "ztcp"}:
            for w in args:
                if re.match(r"-\w+.*[.:]", w.text):
                    self._unresolved(f"a {name} option can change the destination")
                elif not w.text.startswith("-") and not re.fullmatch(r"\d{1,5}(?:-\d{1,5})?", w.text):
                    self._dest(w.text, name)
        elif name in {"dig", "nslookup", "host", "ping", "ping6", "traceroute", "whois"}:
            for w in args:
                if not w.text.startswith(("-", "+")) and not re.fullmatch(r"\d+|[A-Z]{1,6}", w.text):
                    self._dest(w.text.removeprefix("@"), name)
        elif name in {"http", "https", "xh"}:
            operands = [w for w in args if not w.text.startswith("-") and w.text.lower() not in _HTTP_METHODS]
            for j, w in enumerate(operands):
                if j == 0 or "=" not in w.text and "." in (host_of(w.text) or ""):
                    self._dest(re.sub(r"^:(?=\d|/|$)", "localhost:", w.text), name)
            for w in args:
                if w.text.startswith("--proxy"):
                    self._unresolved("a proxy changes the destination")
        else:
            if not any([self._urls(w.text, name) for w in args]):
                self._unresolved(f"{name} does not show its destination")
        if len(self.out.hosts) + len(self.out.unresolved) == before and self.out.outbound:
            if name in {"scp", "rsync"}:
                self.out.outbound = bool(self.out.hosts or self.out.unresolved)  # both ends are local paths
            else:
                self._unresolved(f"{name} does not show its destination")

    def _net_curl(self, args: list[Word]) -> None:
        self._url_client("curl", args, _CURL_SHORT, _CURL_LONG, _CURL_DEST, _CURL_OPAQUE, {"x": "proxy", "K": "config"})

    def _net_wget(self, args: list[Word]) -> None:
        self._url_client("wget", args, _WGET_SHORT, _WGET_LONG, {"base"}, {"input-file", "config", "execute"}, {"i": "input-file", "e": "execute", "B": "base"})

    def _url_client(self, name: str, args: list[Word], short: str, long: set[str], dest: set[str], opaque: set[str], alias: dict[str, str]) -> None:
        def option(opt: str, value: str) -> None:
            if opt in dest:
                self._dest(value, name)
            elif opt in opaque:
                self._unresolved(f"{name} --{opt} can change the destination")

        i, only_operands = 0, False
        while i < len(args):
            text = args[i].text
            nxt = args[i + 1].text if i + 1 < len(args) else ""
            i += 1
            if only_operands or not text.startswith("-") or text == "-":
                self._dest(text, name)
            elif text == "--":
                only_operands = True
            elif text.startswith("--"):
                opt, eq, value = text[2:].partition("=")
                if opt not in long | dest | opaque:  # both tools accept a shortened option name
                    opt = next((o for o in sorted(dest | opaque) if o.startswith(opt)), opt)
                if opt in long or opt in dest or opt in opaque:
                    if not eq:
                        value, i = nxt, i + 1
                    option(opt, value)
            else:
                for j, flag in enumerate(text[1:], start=2):
                    if flag in alias or flag in short:
                        value = text[j:]
                        if not value:
                            value, i = nxt, i + 1
                        option(alias.get(flag, ""), value)
                        break

    def _net_ssh(self, args: list[Word]) -> None:
        self._ssh_options("ssh", args)
        self._ssh_host("ssh", args)

    def _net_sftp(self, args: list[Word]) -> None:
        self._ssh_options("sftp", args)
        self._ssh_host("sftp", args)

    def _ssh_host(self, name: str, args: list[Word]) -> None:
        """Record the first operand. Everything after it is a remote command."""
        i = 0
        while i < len(args):
            text = args[i].text
            i += 1
            if text.startswith("-") and len(text) > 1:
                for j, flag in enumerate(text[1:], start=2):
                    if flag in _SSH_VALUE:
                        i += 0 if text[j:] else 1
                        break
                    if flag not in _SSH_FLAG:
                        self._unresolved(f"{name} {text} is not a known option")
                        return
                continue
            if name == "sftp" and not _SCHEME_RE.match(text):
                text = text.partition(":")[0]
            self._dest(text, name)
            if name == "ssh" and args[i:]:
                self._script(args[i:], name)
            return

    def _ssh_options(self, name: str, args: list[Word]) -> None:
        for i, w in enumerate(args):
            nxt = args[i + 1].text if i + 1 < len(args) else ""
            value = w.text[2:] or nxt
            if w.text.startswith("-o") and re.match(r"(?i)\s*(proxycommand|proxyjump|localcommand|hostname|include|knownhostscommand)", value):
                self._unresolved(f"{name} -o can change the destination")
            elif w.text.startswith("-J"):
                for hop in value.split(","):
                    self._dest(hop, name)
            elif w.text.startswith(("-F", "-S")) and name != "ssh" or w.text.startswith("-F"):
                self._unresolved(f"{name} {w.text[:2]} can change the destination")

    def _net_scp(self, args: list[Word]) -> None:
        self._ssh_options("scp", args)
        self._remote_paths("scp", args)

    def _net_rsync(self, args: list[Word]) -> None:
        for i, w in enumerate(args):
            if w.text.startswith("--rsh="):
                self._embedded(w.text[6:])
            elif re.fullmatch(r"-[a-zA-Z]*e", w.text) and i + 1 < len(args):
                self._ssh_options("ssh", [Word(t) for t in args[i + 1].text.split()])
                if program_name(args[i + 1].text.split(" ")[0]) not in {"ssh"}:
                    self._unresolved("rsync -e names a program other than ssh")
        self._remote_paths("rsync", args)

    def _remote_paths(self, name: str, args: list[Word]) -> None:
        for w in args:
            first = w.text.partition("/")[0]
            if w.text.startswith("-"):
                continue
            if _SCHEME_RE.match(w.text):
                self._dest(w.text, name)
            elif "$" in first and not w.text.startswith(("$HOME/", "$PWD/")):
                self._unresolved(f"the destination given to {name} is not a plain host name")
            elif ":" in first:
                self._dest(first.partition(":")[0], name)

    def _net_socat(self, args: list[Word]) -> None:
        for w in args:
            match = re.match(r"(?i)^(?:tcp|udp|ssl|openssl|sctp|proxy|socks)[\w-]*:([^:,]+)", w.text)
            if match:
                self._dest(match.group(1), "socat")
            elif re.match(r"(?i)^(?:exec|system|shell):", w.text):
                self._embedded(w.text.partition(":")[2])

    def _openssl(self, args: list[Word]) -> None:
        texts = [w.text for w in args]
        if "s_client" not in texts:
            return
        self.out.outbound = True
        targets = [texts[i + 1] for i, t in enumerate(texts[:-1]) if t.lstrip("-") in {"connect", "proxy"}]
        targets += [t for t in texts[-1:] if not t.startswith("-") and t != "s_client" and t not in targets]
        for target in targets:
            self._dest(target, "openssl")
        if not targets:
            self._unresolved("openssl s_client does not show its destination")
