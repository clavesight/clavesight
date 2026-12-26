//go:build linux

package running

// Programs that write a text of their own over their command line: Redis and Valkey put
// their address there ("redis-server *:6379"), so that a list of the running programs shows
// it. What they were started with is then read from what started them: the systemd unit, or
// the record that the container's runtime keeps. From there on it is a command line like any
// other, of which only the settings that were asked for are kept.
//
// Tried 2026-12-26 with Redis 8 from Ubuntu's package, and Redis 8 and Valkey 9 in Docker 29.

import (
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/scan/host/containers"
	"github.com/clavesight/clavesight/internal/scan/host/sysconfig"
)

// titled are those programs. Debian and Ubuntu have Redis's server and its checking tool as
// one file under the tool's name, to which "redis-server" is a link.
var titled = []string{"redis-server", "valkey-server", "redis-check-rdb", "valkey-check-rdb"}

// maxGroup is far more than a control group file holds.
const maxGroup = 64 << 10

// behindTitle gives what a program was started with, and the folder it was started in, if
// command is a text of its own: one word with a space in it. Without another record it gives
// the command as it is.
func behindTitle(folder, program string, command []string, cwd string) ([]string, string) {
	if !slices.Contains(titled, path.Base(program)) || len(command) != 1 || !strings.Contains(command[0], " ") {
		return command, cwd
	}
	file, err := os.Open(folder + "/cgroup")
	if err != nil {
		return command, cwd
	}
	defer file.Close()
	group, err := io.ReadAll(io.LimitReader(file, maxGroup))
	if err != nil {
		return command, cwd
	}
	server := path.Base(strings.Fields(command[0])[0]) // "redis-server"
	started, from := containers.CommandOf("/", string(group))
	if started == nil {
		started, from = sysconfig.UnitCommand("/", string(group))
	}
	if started = commandOf(started, server); started != nil {
		return started, from
	}
	return command, cwd
}

// commandOf takes the server's own command out of the one that led to it: a container's
// often starts with a script ("docker-entrypoint.sh redis-server FILE") or a shell ("sh -c
// 'exec redis-server FILE'"). It gives none if the server is not named there.
func commandOf(words []string, server string) []string {
	for i, word := range words {
		if path.Base(word) == server {
			return words[i:]
		}
		// The official images start the server themselves if they are given only a file or
		// options.
		if path.Base(word) == "docker-entrypoint.sh" && i+1 < len(words) &&
			(strings.HasPrefix(words[i+1], "-") || strings.HasSuffix(words[i+1], ".conf")) {
			return append([]string{server}, words[i+1:]...)
		}
		if word == "-c" && i > 0 && strings.HasSuffix(path.Base(words[i-1]), "sh") && i+1 < len(words) {
			// A line for a shell is taken only if it needs no shell to understand it.
			if line := words[i+1]; !strings.ContainsAny(line, "\"'`$\\|&;<>(){}*?~#\n") {
				return commandOf(strings.Fields(line), server)
			}
			return nil
		}
	}
	return nil
}
