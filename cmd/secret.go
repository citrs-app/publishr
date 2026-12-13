package cmd

import (
	"bufio"
	"os"
	"strings"

	"golang.org/x/term"
)

// readSecretLine reads one line with terminal echo disabled when stdin
// is a terminal, so pasted tokens do not appear on screen. Falls back to
// a plain buffered read for pipes (CI).
func readSecretLine() (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return strings.TrimRight(line, "\r\n"), err
}
