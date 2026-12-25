package core

import (
	"fmt"
	"io"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/helptext"
	"github.com/the-it-dept/honeypot/internal/shell"
)

// usage is how to call each command, a line for each form, and then a word or two of our own on what it does. The
// programs' own help texts are not ours to copy: see helptext.
//
//nolint:gosec // G101 is the word password
var usage = map[string]string{
	"base32":   "[OPTION]... [FILE]\nTurns data into base32 text and back.",
	"base64":   "[OPTION]... [FILE]\nTurns data into base64 text and back.",
	"b2sum":    "[OPTION]... [FILE]...\nWorks out BLAKE2b checksums, or checks them.",
	"basenc":   "[OPTION]... [FILE]\nEncodes or decodes to base 16, 32, 64 and others.",
	"csplit":   "[OPTION]... FILE PATTERN...\nCuts a file where patterns match.",
	"diff3":    "[OPTION]... MYFILE OLDFILE YOURFILE\nCompares three files.",
	"numfmt":   "[OPTION]... [NUMBER]...\nTurns numbers into and out of human units.",
	"pathchk":  "[OPTION]... NAME...\nSays whether file names are fit for use.",
	"pr":       "[OPTION]... [FILE]...\nLays files out in pages.",
	"sdiff":    "[OPTION]... FILE1 FILE2\nCompares two files side by side.",
	"tsort":    "[OPTION] [FILE]\nPuts pairs in an order that keeps each before its partner.",
	"basename": "NAME [SUFFIX]\nOPTION... NAME...\nShows the last part of a path.",
	"cat":      "[OPTION]... [FILE]...\nCopies files, one after another, to the output.",
	"chgrp":    "[OPTION]... GROUP FILE...\n[OPTION]... --reference=RFILE FILE...\nGives files to another group.",
	"chmod":    "[OPTION]... MODE[,MODE]... FILE...\n[OPTION]... OCTAL-MODE FILE...\n[OPTION]... --reference=RFILE FILE...\nSets who may read, write and run files.",
	"chown":    "[OPTION]... [OWNER][:[GROUP]] FILE...\n[OPTION]... --reference=RFILE FILE...\nGives files to another owner.",
	"cksum":    "[OPTION]... [FILE]...\nWorks out checksums, or checks them.",
	"comm":     "[OPTION]... FILE1 FILE2\nLines up two sorted files.",
	"cp":       "[OPTION]... [-T] SOURCE DEST\n[OPTION]... SOURCE... DIRECTORY\n[OPTION]... -t DIRECTORY SOURCE...\nMakes copies of files and, with -r, directories.",
	"cut":      "OPTION... [FILE]...\nPicks columns or fields out of each line.",
	"date":     "[OPTION]... [+FORMAT]\n[-u|--utc|--universal] [MMDDhhmm[[CC]YY][.ss]]\nTells the time, or sets it.",
	"dd":       "[OPERAND]...\nOPTION\nCopies blocks, as if=, of=, bs= and count= say.",
	"dirname":  "[OPTION] NAME...\nShows a path without its last part.",
	"du":       "[OPTION]... [FILE]...\n[OPTION]... --files0-from=F\nAdds up the space files use.",
	"env":      "[OPTION]... [-] [NAME=VALUE]... [COMMAND [ARG]...]\nRuns a command with a changed environment, or shows this one.",
	"expand":   "[OPTION]... [FILE]...\nTurns tabs into spaces.",
	"expr":     "EXPRESSION\nOPTION\nWorks out an expression.",
	"factor":   "[OPTION] [NUMBER]...\nFinds the primes a number is made of.",
	"find":     "[-H] [-L] [-P] [-Olevel] [-D debugopts] [path...] [expression]\n",
	"fmt":      "[-WIDTH] [OPTION]... [FILE]...\nEvens out the lines of paragraphs.",
	"fold":     "[OPTION]... [FILE]...\nBreaks long lines.",
	"grep":     "[OPTION]... PATTERNS [FILE]...\nShows the lines that match.",
	"groups":   "[OPTION]... [USERNAME]...\nLists the groups a user is in.",
	"gzip":     "[OPTION]... [FILE]...\nPacks files, or with -d unpacks them.",
	"head":     "[OPTION]... [FILE]...\nShows the start of each file.",
	"id":       "[OPTION]... [USER]...\nShows user and group numbers.",
	"install":  "[OPTION]... [-T] SOURCE DEST\n[OPTION]... SOURCE... DIRECTORY\n[OPTION]... -t DIRECTORY SOURCE...\n[OPTION]... -d DIRECTORY...\nCopies files and sets their modes and owners.",
	"join":     "[OPTION]... FILE1 FILE2\nJoins lines that have a field in common.",
	"ln":       "[OPTION]... [-T] TARGET LINK_NAME\n[OPTION]... TARGET\n[OPTION]... TARGET... DIRECTORY\n[OPTION]... -t DIRECTORY TARGET...\nMakes links.",
	"ls":       "[OPTION]... [FILE]...\nLists files.",
	"md5sum":   "[OPTION]... [FILE]...\nWorks out MD5 checksums, or checks them.",
	"mkdir":    "[OPTION]... DIRECTORY...\nMakes directories.",
	"mktemp":   "[OPTION]... [TEMPLATE]\nMakes a file or directory with a name nobody else has.",
	"mv":       "[OPTION]... [-T] SOURCE DEST\n[OPTION]... SOURCE... DIRECTORY\n[OPTION]... -t DIRECTORY SOURCE...\nMoves or renames files.",
	"nice":     "[OPTION] [COMMAND [ARG]...]\nRuns a command with another priority.",
	"nl":       "[OPTION]... [FILE]...\nNumbers lines.",
	"nohup":    "COMMAND [ARG]...\nOPTION\nRuns a command that outlives the terminal.",
	"od":       "[OPTION]... [FILE]...\n[-abcdfilosx]... [FILE] [[+]OFFSET[.][b]]\n--traditional [OPTION]... [FILE] [[+]OFFSET[.][b] [+][LABEL][.][b]]\nShows bytes as numbers or characters.",
	"paste":    "[OPTION]... [FILE]...\nPuts files side by side.",
	"printenv": "[OPTION]... [VARIABLE]...\nShows the environment.",
	"readlink": "[OPTION]... FILE...\nShows where links lead.",
	"realpath": "[OPTION]... FILE...\nShows the full path of files.",
	"rm":       "[OPTION]... [FILE]...\nRemoves files and, with -r, directories.",
	"rmdir":    "[OPTION]... DIRECTORY...\nRemoves empty directories.",
	"sed":      "[OPTION]... {script-only-if-no-other-script} [input-file]...\n",
	"seq":      "[OPTION]... LAST\n[OPTION]... FIRST LAST\n[OPTION]... FIRST INCREMENT LAST\nCounts.",
	"shred":    "[OPTION]... FILE...\nWrites over files so that they are hard to get back.",
	"shuf":     "[OPTION]... [FILE]\n-e [OPTION]... [ARG]...\n-i LO-HI [OPTION]...\nPuts lines in a random order.",
	"sleep":    "NUMBER[SUFFIX]...\nOPTION\nWaits.",
	"sort":     "[OPTION]... [FILE]...\n[OPTION]... --files0-from=F\nPuts lines in order.",
	"split":    "[OPTION]... [FILE [PREFIX]]\nCuts a file into pieces.",
	"stat":     "[OPTION]... FILE...\nShows what the file system knows of a file.",
	"stdbuf":   "OPTION... COMMAND\nRuns a command with other buffering.",
	"stty":     "[-F DEVICE | --file=DEVICE] [SETTING]...\n[-F DEVICE | --file=DEVICE] [-a|--all]\n[-F DEVICE | --file=DEVICE] [-g|--save]\nShows or changes the terminal's settings.",
	"sum":      "[OPTION]... [FILE]...\nWorks out an old checksum and the size in blocks.",
	"sync":     "[OPTION] [FILE]...\nWrites what is waiting to the disk.",
	"tac":      "[OPTION]... [FILE]...\nShows files last line first.",
	"tail":     "[OPTION]... [FILE]...\nShows the end of each file.",
	"tar":      "[OPTION...] [FILE]...\nPacks files into an archive and takes them out.",
	"tee":      "[OPTION]... [FILE]...\nCopies its input to files as well as to the output.",
	"timeout":  "[OPTION] DURATION COMMAND [ARG]...\n[OPTION]\nRuns a command and ends it if it takes too long.",
	"touch":    "[OPTION]... FILE...\nSets files' times, making the files if need be.",
	"tr":       "[OPTION]... STRING1 [STRING2]\nChanges or removes characters.",
	"truncate": "OPTION... FILE...\nMakes files shorter or longer.",
	"tty":      "[OPTION]...\nNames the terminal.",
	"unexpand": "[OPTION]... [FILE]...\nTurns spaces into tabs.",
	"uniq":     "[OPTION]... [INPUT [OUTPUT]]\nDrops or counts repeated lines.",
	"unlink":   "FILE\nOPTION\nRemoves one file.",
	"users":    "[OPTION]... [FILE]\nLists who is logged in.",
	"wc":       "[OPTION]... [FILE]...\n[OPTION]... --files0-from=F\nCounts lines, words and bytes.",
	"whoami":   "[OPTION]...\nNames the user.",
	"xargs":    "[OPTION]... COMMAND [INITIAL-ARGS]...\nRuns a command with arguments read from the input.",
	"yes":      "[STRING]...\nOPTION\nRepeats a line until stopped.",

	// The shadow suite.
	"chage":     "s:[options] LOGIN",
	"chfn":      "s:[options] [LOGIN]",
	"chgpasswd": "s:[options]",
	"chpasswd":  "s:[options]",
	"chsh":      "s:[options] [LOGIN]",
	"groupmod":  "s:[options] GROUP",
	"grpck":     "s:[options] [group [gshadow]]",
	"newusers":  "s:[options]",
	"pwck":      "s:[options] [passwd [shadow]]",
	"gpasswd":   "s:[option] GROUP",
	"groupadd":  "s:[options] GROUP",
	"groupdel":  "s:[options] GROUP",
	"passwd":    "=" + passwdUsage,
	"useradd":   "s:[options] LOGIN\n-D\n-D [options]",
	"userdel":   "s:[options] LOGIN",
	"usermod":   "s:[options] LOGIN",
	"clear":     "s:[options]",
	"reset":     "s:[options] [terminal]",
	"tset":      "s:[options] [terminal]",
	"tput":      "s:[options] [command]",

	// util-linux and procps.
	"colrm":     "u:[startcol [endcol]]",
	"col":       "u:[options]",
	"hardlink":  "u:[options] <directory>|<file>...",
	"look":      "u:[options] <string> [<file>...]",
	"namei":     "u:[options] <pathname>...",
	"rename.ul": "u:[options] <expression> <replacement> <file>...",
	"ul":        "u:[options] [<file> ...]",
	"column":    "u:[options] [<file>...]",
	"hexdump":   "u:[options] <file>...",
	"ionice":    "u:[options] -p <pid>...\n[options] -P <pgid>...\n[options] -u <uid>...\n[options] <command>",
	"logger":    "u:[options] [<message>]",
	"mesg":      "u:[options] [y | n]",
	"more":      "u:[options] <file>...",
	"script":    "u:[options] [file]",
	"setsid":    "u:[options] <program> [arguments ...]",
	"su":        "u:[options] [-] [<user> [<argument>...]]",
	"wall":      "u:[options] [<file> | <message>]",
	"watch":     "u:[options] command",
	"whereis":   "u:[options] [-BMS <dir>... -f] <name>",
	"write":     "u:[options] <user> [<ttyname>]",

	// The rest have ways of their own.
	"bc":      "=usage: %s [options] [file ...]\n",
	"bzip2":   "=\n   usage: %s [flags and input files in any order]\n\n   -z packs, -d unpacks, -c writes to the output, -k keeps the input, -1 to -9 set the block size\n\n",
	"crontab": "=crontab: usage error: unrecognized option\n" + crontabUsage,
	"file":    "=" + fileUsage,
	"lsattr":  "=Usage: %s [-RVadlpv] [files...]\n",
	"mawk":    "=Usage: mawk [Options] [Program] [file ...]\n\nProgram:\n    The program itself, or -f and a file that holds it.\n",
	"rev":     "=Usage: %s [options] [file ...]\n",
	"strings": "=Usage: %s [option(s)] [file(s)]\n",
	"unzip":   "=" + unzipUsage,
	"zipinfo": "=" + unzipUsage,
	"xxd":     "=" + xxdUsage,
	"xz":      "=Usage: %s [OPTION]... [FILE]...\nPacks files into .xz, or with -d unpacks them.\n\n  -z packs, -d unpacks, -c writes to the output, -k keeps the input, -0 to -9 set the effort\n",
	"zip":     "=Copyright (c) 1990-2008 Info-ZIP - Type 'zip \"-L\"' for software license.\nZip 3.0 (July 5th 2008). Usage:\nzip [-options] [-b path] [-t mmddyyyy] [-n suffixes] [zipfile list] [-xi list]\n",
}

const (
	crontabUsage = "usage:\tcrontab [-u user] [-n] file\n\tcrontab [ -u user ] [ -i ] { -e | -l | -r }\n\n\t-h\t(displays this help message)\n\n\tfile\t(default operation is replace, per 1003.2)\n" +
		"\t-n\t(dry run: checks the syntax, then bails out)\n\t-u user\t(choose the user whose crontab is touched)\n\n\t-e\t(edit user's crontab)\n\t-l\t(list user's crontab)\n\t-r\t(delete user's crontab)\n\n\t-i\t(prompt before deleting user's crontab)\n"
	fileUsage = "Usage: file [-bcCdEhikLlNnprsSvzZ0] [--apple] [--extension] [--mime-encoding]\n            [--mime-type] [-e <testname>] [-F <separator>]  [-f <namefile>]\n" +
		"            [-m <magicfiles>] [-P <parameter=value>] [--exclude-quiet]\n            <file> ...\n       file -C [-m <magicfiles>]\n       file [--help]\n"
	xxdUsage = "Usage:\n       xxd [options] [infile [outfile]]\n    or\n       xxd -r [-s [-]offset] [-c cols] [-ps] [infile [outfile]]\n"
)

// manner is what a program does about an option it does not know, where that is not GNU's "Try 'x --help'".
type manner struct {
	as     string // the name it calls itself
	status int
	short  bool   // it has no long options, so --x is a bad "-"
	after  string // what follows the complaint; "usage" is all of --help
}

var manners = map[string]manner{
	"tar":    {status: 64, after: "Try '%s --help' or '%[1]s --usage' for more information.\n"},
	"getent": {status: 64, after: "Try `%s --help' or `%[1]s --usage' for more information.\n"},
	"gzip":   {as: "gzip", after: "Try `%s --help' for more information.\n"},
	"gunzip": {as: "gzip", after: "Try `%s --help' for more information.\n"},
	"zcat":   {as: "gzip", after: "Try `%s --help' for more information.\n"},
	"diff":   {after: "%s: Try '%[1]s --help' for more information.\n"},
	"cmp":    {after: "%s: Try '%[1]s --help' for more information.\n"},
	"xz":     {after: "%s: Try `%[1]s --help' for more information.\n"}, "unxz": {after: "%s: Try `%[1]s --help' for more information.\n"}, "xzcat": {after: "%s: Try `%[1]s --help' for more information.\n"}, "lzma": {after: "%s: Try `%[1]s --help' for more information.\n"}, "unlzma": {after: "%s: Try `%[1]s --help' for more information.\n"}, "lzcat": {after: "%s: Try `%[1]s --help' for more information.\n"},
	"grep":    {after: "Usage: %s [OPTION]... PATTERNS [FILE]...\nTry '%[1]s --help' for more information.\n"},
	"sed":     {after: "usage"},
	"bc":      {after: "usage"},
	"strings": {after: "usage"},
	"watch":   {after: "usage"},
	"file":    {after: fileUsage},
	"lsattr":  {after: "usage", short: true},
	"crontab": {after: "usage", short: true},
	"clear":   {after: "usage", short: true},
	"visudo":  {after: visudoUsage},
	"tset":    {after: "usage", short: true},
	"reset":   {after: "usage", short: true},
	"tput":    {after: "usage", short: true, status: 2},
	"at":      {after: atUsage, short: true}, "batch": {after: atUsage, short: true}, "atq": {after: atUsage, short: true}, "atrm": {after: atUsage, short: true},
	"setsid": {status: 1}, "ionice": {status: 1}, "mesg": {status: 1},
	"chpasswd": {after: "usage", status: 2}, "useradd": {after: "usage", status: 2}, "usermod": {after: "usage", status: 2},
	"userdel": {after: "usage", status: 2}, "groupadd": {after: "usage", status: 2}, "groupdel": {after: "usage", status: 2},
	"gpasswd": {after: "usage", status: 2}, "chage": {after: "usage", status: 2}, "chsh": {after: "usage", status: 1}, "chfn": {after: "usage", status: 1},
	"groupmod": {after: "usage", status: 2}, "chgpasswd": {after: "usage", status: 1}, "newusers": {after: "usage", status: 1}, "pwck": {after: "usage", status: 1}, "grpck": {after: "usage", status: 1},
	"sdiff": {after: "%s: Try '%[1]s --help' for more information.\n"}, "diff3": {after: "%s: Try '%[1]s --help' for more information.\n"},
	"passwd":   {after: "usage", status: 6},
	"xargs":    {after: "Try '%s --help' for more information.\n"},
	"find":     {after: ""},
	"tempfile": {after: "Try `%s --help' for more information.\n"},
}

// mistake ends the complaint about an option, and is the exit status.
func mistake(p *shell.Proc, status int) int {
	if base(p) == "rm" {
		for _, a := range p.Args { // a file whose name begins with a dash
			if len(a) > 1 && a[0] == '-' && exists(p, a) {
				warn(p, "Try '%s ./%s' to remove the file %s.", p.Name, quoteName(a), quote(a))
				break
			}
		}
	}
	m, ok := manners[base(p)]
	switch {
	case !ok || m.after == "" && base(p) != "find":
		warn(p, "Try '%s --help' for more information.", p.Name)
	case m.after == "usage":
		_, _ = io.WriteString(p.Stderr, usageText(p))
	case m.after != "":
		s := m.after
		if strings.Contains(s, "%") {
			s = fmt.Sprintf(s, or(m.as, p.Name))
		}
		_, _ = io.WriteString(p.Stderr, s)
	}
	if m.status != 0 {
		return m.status
	}
	return status
}

// packages gives the version line of commands that are not coreutils.
var packages = map[string]string{
	"file": "file-5.45\nmagic file from /etc/magic:/usr/share/misc/magic", "xz": "xz (XZ Utils) 5.4.5\nliblzma 5.4.5", "unxz": "xz (XZ Utils) 5.4.5\nliblzma 5.4.5", "xzcat": "xz (XZ Utils) 5.4.5\nliblzma 5.4.5", "lzma": "xz (XZ Utils) 5.4.5\nliblzma 5.4.5", "unlzma": "xz (XZ Utils) 5.4.5\nliblzma 5.4.5", "lzcat": "xz (XZ Utils) 5.4.5\nliblzma 5.4.5", "tempfile": "tempfile 5.17",
	"grep": "grep (GNU grep) 3.11", "egrep": "grep (GNU grep) 3.11", "fgrep": "grep (GNU grep) 3.11",
	"sed": "sed (GNU sed) 4.9\nPackaged by Debian", "find": "find (GNU findutils) 4.9.0", "xargs": "xargs (GNU findutils) 4.9.0",
	"tar": "tar (GNU tar) 1.35", "gzip": "gzip 1.12", "gunzip": "gunzip (gzip) 1.12", "zcat": "zcat (gzip) 1.12",
	"diff": "diff (GNU diffutils) 3.10", "cmp": "cmp (GNU diffutils) 3.10", "make": "GNU Make 4.3",
	"which": "GNU which v2.21, Copyright (C) 1999 - 2015 Carlo Wood.", "nano": " GNU nano, version 7.2",
	"diff3": "diff3 (GNU diffutils) 3.10", "sdiff": "sdiff (GNU diffutils) 3.10",
	"hardlink": "hardlink from util-linux 2.39.3 (features: reflink, cryptoapi)",
	"bc":       "bc 1.07.1", "less": "less 590 (GNU regular expressions)",
	"strings": "GNU strings (GNU Binutils for Ubuntu) 2.42", "watch": "watch from procps-ng 4.0.4", "ed": "GNU ed 1.20.1",
	"getent": "getent (Ubuntu GLIBC 2.39-0ubuntu8.7) 2.39",
}

var authors = map[string]string{
	"b2sum": "Pádraig Brady and Samuel Neves", "basenc": "Simon Josefsson and Assaf Gordon", "csplit": "Stuart Kemp and David MacKenzie", "diff3": "Randy Smith", "numfmt": "Assaf Gordon",
	"pathchk": "Paul Eggert, David MacKenzie, and Jim Meyering", "pr": "Pete TerMaat and Roland Huebner", "sdiff": "Thomas Lord", "tsort": "Mark Kettenis",
	"cat": "Torbjörn Granlund and Richard M. Stallman", "ls": "Richard M. Stallman and David MacKenzie",
	"rm": "Paul Rubin, David MacKenzie, Richard M. Stallman,\nand Jim Meyering", "mkdir": "David MacKenzie",
	"cp": "Torbjörn Granlund, David MacKenzie, and Jim Meyering", "mv": "Mike Parker, David MacKenzie, and Jim Meyering",
	"head": "David MacKenzie and Jim Meyering", "wc": "Paul Rubin and David MacKenzie", "date": "David MacKenzie",
	"tail": "Paul Rubin, David MacKenzie, Ian Lance Taylor,\nand Jim Meyering", "echo": "Brian Fox and Chet Ramey",
	"chmod": "David MacKenzie and Jim Meyering", "sort": "Mike Haertel and Paul Eggert", "whoami": "Richard Mlynarik",
	"id": "Arnold Robbins and David MacKenzie", "env": "Richard Mlynarik, David MacKenzie, and Assaf Gordon",
	"nohup": "Jim Meyering", "timeout": "Pádraig Brady", "stat": "Michael Meskes", "uniq": "Richard M. Stallman and David MacKenzie", "sha256sum": "Ulrich Drepper, Scott Miller, and David Madore",
	"md5sum": "Ulrich Drepper, Scott Miller, and David Madore", "sha1sum": "Ulrich Drepper, Scott Miller, and David Madore", "sha512sum": "Ulrich Drepper, Scott Miller, and David Madore",
	"du": "Torbjörn Granlund, David MacKenzie, Paul Eggert,\nand Jim Meyering", "tee": "Mike Parker, Richard M. Stallman, and David MacKenzie", "split": "Torbjörn Granlund and Richard M. Stallman", "seq": "Ulrich Drepper",
	"touch": "Paul Rubin, Arnold Robbins, Jim Kingdon,\nDavid MacKenzie, and Randy Smith", "ln": "Mike Parker and David MacKenzie", "sleep": "Jim Meyering and Paul Eggert", "readlink": "Dmitry V. Levin", "realpath": "Pádraig Brady", "shuf": "Paul Eggert",
	"find": "Eric B. Decker, James Youngman, and Kevin Dalley", "xargs": "Eric B. Decker, James Youngman, and Kevin Dalley", "tar": "John Gilmore and Jay Fenlason",
	"diff": "Paul Eggert, Mike Haertel, David Hayes,\nRichard Stallman, and Len Tower", "cmp": "Torbjörn Granlund and David MacKenzie", "dd": "Paul Rubin, David MacKenzie, and Stuart Kemp",
	"base64": "Simon Josefsson", "cut": "David M. Ihnat, David MacKenzie, and Jim Meyering", "tr": "Jim Meyering",
	"grep":   "Mike Haertel and others; see\n<https://git.savannah.gnu.org/cgit/grep.git/tree/AUTHORS>",
	"base32": "Simon Josefsson", "chgrp": "David MacKenzie and Jim Meyering", "chown": "David MacKenzie and Jim Meyering", "cksum": "Pádraig Brady and Q. Frank Xia", "comm": "Richard M. Stallman and David MacKenzie", "dir": "Richard M. Stallman and David MacKenzie", "vdir": "Richard M. Stallman and David MacKenzie", "dirname": "David MacKenzie and Jim Meyering", "expr": "Mike Parker, James Youngman, and Paul Eggert", "factor": "Paul Rubin, Torbjörn Granlund, and Niels Möller", "fmt": "Ross Paterson", "groups": "David MacKenzie and James Youngman", "join": "Mike Haertel", "mktemp": "Jim Meyering and Eric Blake", "nl": "Scott Bartram and David MacKenzie", "od": "Jim Meyering", "paste": "David M. Ihnat and David MacKenzie", "printenv": "David MacKenzie and Richard Mlynarik", "shred": "Colin Plumb", "stdbuf": "Pádraig Brady", "truncate": "Pádraig Brady", "sum": "Kayvan Aghaiepour and David MacKenzie", "sync": "Jim Meyering and Giuseppe Scrivano", "tac": "Jay Lepreau and David MacKenzie", "unlink": "Michael Stone", "users": "Joseph Arceneaux and David MacKenzie",
}

// help answers --help. Its first line is the real one.
func help(p *shell.Proc) int {
	if st, ok := helptext.Show(p, "--help"); ok {
		return st
	}
	_, _ = io.WriteString(p.Stdout, usageText(p))
	return 0
}

// usageText is what --help prints, which some programs also print after a mistake.
func usageText(p *shell.Proc) string {
	if t, ok := helptext.Get(p.Name, "--help"); ok {
		return t.Out + t.Err
	}
	n := base(p)
	like := map[string]string{"hd": "hexdump", "pager": "more", "awk": "mawk", "nawk": "mawk", "bunzip2": "bzip2", "bzcat": "bzip2", "unxz": "xz", "xzcat": "xz", "lzma": "xz", "unlzma": "xz", "lzcat": "xz", "egrep": "grep", "fgrep": "grep", "dir": "ls", "vdir": "ls", "gunzip": "gzip", "zcat": "gzip"}[n]
	if like == "" {
		like = n
	}
	if strings.HasSuffix(n, "sum") && usage[n] == "" {
		like = "md5sum"
	}
	u, ok := usage[like]
	if !ok {
		u = "[OPTION]... [FILE]...\n"
	}
	const ours = "  -h, --help     show this and stop\n"
	kind, rest, _ := strings.Cut(u, ":")
	switch {
	case u[0] == '=':
		if strings.Contains(u, "%s") {
			return fmt.Sprintf(u[1:], p.Name)
		}
		return u[1:]
	case kind == "s":
		return "Usage: " + p.Name + " " + strings.ReplaceAll(rest, "\n", "\n       "+p.Name+" ") + "\n\nOptions:\n" + ours + "\n"
	case kind == "u":
		return "\nUsage:\n " + p.Name + " " + strings.ReplaceAll(rest, "\n", "\n "+p.Name+" ") + "\n\nOptions:\n" + ours + "\n"
	}
	l := strings.Split(u, "\n")
	s := "Usage: " + p.Name + " " + l[0] + "\n"
	for _, x := range l[1 : len(l)-1] {
		s += "  or:  " + p.Name + " " + x + "\n"
	}
	if about := l[len(l)-1]; about != "" {
		s += about + "\n"
	}
	return s + "\n      --help     show this and stop\n      --version  show the version and stop\n"
}

const gpl = `License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
`

// utilLinux are the programs that say no more than their name and the version of the package.
const utilLinux = "col colcrt colrm column hd hexdump ionice logger look mesg more namei pager rename.ul rev script setsid su ul wall whereis write"

const gzipTerms = "This is free software.  You may redistribute copies of it under the terms of\nthe GNU General Public License <https://www.gnu.org/licenses/gpl.html>.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by "

// ownVersions are the ones whose words are not those of the rest.
var ownVersions = map[string]string{
	"gzip":    "Copyright (C) 2018 Free Software Foundation, Inc.\nCopyright (C) 1993 Jean-loup Gailly.\n" + gzipTerms + "Jean-loup Gailly.\n",
	"gunzip":  "Copyright (C) 2007, 2011-2018 Free Software Foundation, Inc.\n" + gzipTerms + "Paul Eggert.\n",
	"zcat":    "Copyright (C) 2007, 2011-2018 Free Software Foundation, Inc.\n" + gzipTerms + "Paul Eggert.\n",
	"getent":  "Copyright (C) 2024 Free Software Foundation, Inc.\nThis is free software; see the source for copying conditions.  There is NO\nwarranty; not even for MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.\nWritten by Thorsten Kukuk.\n",
	"bc":      "Copyright 1991-1994, 1997, 1998, 2000, 2004, 2006, 2008, 2012-2017 Free Software Foundation, Inc.\n",
	"strings": "Copyright (C) 2024 Free Software Foundation, Inc.\nThis program is free software; you may redistribute it under the terms of\nthe GNU General Public License version 3 or (at your option) any later version.\nThis program has absolutely no warranty.\n",
}

// version answers --version.
func version(p *shell.Proc) int {
	if st, ok := helptext.Show(p, "--version"); ok {
		return st
	}
	n := base(p)
	if m := manners[n]; strings.HasPrefix(usage[n], "s:") && m.after == "usage" && !m.short { // the shadow suite has none
		errf(p, "unrecognized option '--version'")
		return mistake(p, 1)
	}
	if n == "visudo" {
		_, _ = io.WriteString(p.Stdout, visudoVersion)
		return 0
	}
	if hasWord(utilLinux, n) {
		_, _ = io.WriteString(p.Stdout, n+" from util-linux 2.39.3\n")
		return 0
	}
	v, year := packages[n], or(map[string]string{"sed": "2022", "gzip": "2018", "find": "2022", "xargs": "2022"}[n], "2023")
	switch {
	case n == "hardlink", n == "tempfile", strings.Contains(v, "procps"), strings.HasPrefix(v, "GNU which"), strings.HasPrefix(v, "xz"), strings.HasPrefix(v, "file"):
		_, _ = io.WriteString(p.Stdout, v+"\n")
		return 0
	case v == "":
		v = n + map[bool]string{true: " (coreutils) 9.4", false: " (GNU coreutils) 9.4"}[n == "dd"]
	}
	if t := ownVersions[n]; t != "" {
		_, _ = io.WriteString(p.Stdout, v+"\n"+t)
		return 0
	}
	s := v + "\nCopyright (C) " + year + " Free Software Foundation, Inc.\n" + gpl
	a := authors[n]
	if a == "" && packages[n] == "" {
		a = "David MacKenzie"
	}
	if n == "sed" {
		a = "Jay Fenlason, Tom Lord, Ken Pizzini,\nPaolo Bonzini, Jim Meyering, and Assaf Gordon"
	}
	if a != "" {
		s += "\nWritten by " + a + ".\n"
	}
	s += map[string]string{"sed": "\nThis sed program was built with SELinux support.\nSELinux is disabled on this system.\n\nGNU sed home page: <https://www.gnu.org/software/sed/>.\nGeneral help using GNU software: <https://www.gnu.org/gethelp/>.\n",
		"find": "Features enabled: D_TYPE O_NOFOLLOW(enabled) LEAF_OPTIMISATION FTS(FTS_CWDFD) CBO(level=2) \n", "grep": "\ngrep -P uses PCRE2 10.42 2022-12-11\n"}[n]
	_, _ = io.WriteString(p.Stdout, s)
	return 0
}
