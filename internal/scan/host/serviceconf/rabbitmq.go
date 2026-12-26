package serviceconf

// RabbitMQ's settings. They are in rabbitmq.conf and conf.d, one on a line, and also in two
// files written in Erlang (erlangtext.go):
//
//	[{rabbit, [{ssl_listeners, [5671]},
//	           {ssl_options, [{certfile, "/etc/rabbitmq/cert.pem"},
//	                          {versions, ['tlsv1.3', 'tlsv1.2']}]}]}].
//
// How they go together was tried on 2026-12-26 with 4.4:
//
//   - advanced.config is read after rabbitmq.conf, and each setting there ("ssl_options")
//     takes the place of all that rabbitmq.conf says under it, not only of the same lines;
//   - if there is a rabbitmq.config, from before version 3.7, the others are not read.
//
// What the Erlang files say is given here in the words of rabbitmq.conf.

import (
	"net"
	"path"
	"strconv"
	"strings"
)

// rabbitFolders are where the files are: on Linux, and on FreeBSD.
var rabbitFolders = []string{"/etc/rabbitmq", "/usr/local/etc/rabbitmq"}

// rabbitGroups are the settings in Erlang that matter, by application and name, and what
// their words start with in rabbitmq.conf.
var rabbitGroups = []struct {
	application, name, prefix string
	read                      func(prefix string, setting erlangTerm) []Line
}{
	{"rabbit", "ssl_options", "ssl_options.", rabbitOptions},
	{"rabbit", "ssl_listeners", "listeners.ssl.", rabbitPorts},
	{"rabbitmq_mqtt", "ssl_listeners", "mqtt.listeners.ssl.", rabbitPorts},
	{"rabbitmq_stomp", "ssl_listeners", "stomp.listeners.ssl.", rabbitPorts},
	{"rabbitmq_stream", "ssl_listeners", "stream.listeners.ssl.", rabbitPorts},
	{"rabbitmq_management", "ssl_config", "management.ssl.", rabbitOptions},
	{"rabbitmq_management", "listener", "management.ssl.", rabbitOldPages},
	{"rabbitmq_prometheus", "ssl_config", "prometheus.ssl.", rabbitOptions},
	{"rabbitmq_web_mqtt", "ssl_config", "web_mqtt.ssl.", rabbitOptions},
	{"rabbitmq_web_stomp", "ssl_config", "web_stomp.ssl.", rabbitOptions},
}

// RabbitMQLines gives RabbitMQ's settings from all of its files, in the order in which they
// count.
func RabbitMQLines(root string) []PlacedLine {
	for _, folder := range rabbitFolders {
		file := path.Join(folder, "rabbitmq.config")
		if text, there := proxyFile(root, file); there {
			lines, _ := rabbitErlang(file, text)
			return lines
		}
	}
	lines := []PlacedLine{}
	for _, config := range RabbitMQ.Open(root) {
		lines = append(lines, config.InOrder()...)
	}
	for _, folder := range rabbitFolders {
		file := path.Join(folder, "advanced.config")
		text, there := proxyFile(root, file)
		if !there {
			continue
		}
		more, replaced := rabbitErlang(file, text)
		kept := []PlacedLine{}
		for _, line := range lines {
			if !hasPrefixIn(line.Word, replaced) {
				kept = append(kept, line)
			}
		}
		lines = append(kept, more...)
	}
	return lines
}

// hasPrefixIn says whether a word starts with one of the prefixes.
func hasPrefixIn(word string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(word, prefix) {
			return true
		}
	}
	return false
}

// rabbitErlang reads a file written in Erlang. replaced are the starts of the words whose
// settings it replaces. Of a file that cannot be read, which RabbitMQ would not start with,
// it gives nothing.
func rabbitErlang(file, text string) (lines []PlacedLine, replaced []string) {
	settings, ok := parseErlang(text)
	if !ok {
		return nil, nil
	}
	for _, group := range rabbitGroups {
		application, _ := settings.setting(group.application)
		setting, there := application.setting(group.name)
		if !there {
			continue
		}
		replaced = append(replaced, group.prefix)
		for _, line := range group.read(group.prefix, setting) {
			lines = append(lines, PlacedLine{Path: file, Line: line})
		}
	}
	return lines, replaced
}

// rabbitOptions reads "[{certfile, "..."}, {versions, [...]}]": the options of TLS, with the
// port and address of a page. Those of the Prometheus page are in "ssl_opts" inside them.
func rabbitOptions(prefix string, options erlangTerm) (lines []Line) {
	for _, name := range []string{"port", "ip", "certfile", "keyfile", "versions", "supported_groups"} {
		value, there := options.setting(name)
		switch {
		case !there:
		case value.kind == erlangList:
			for i, item := range value.items {
				lines = append(lines, Line{Word: prefix + name + "." + strconv.Itoa(i+1), Values: []string{item.text}, Number: item.line})
			}
		default:
			lines = append(lines, Line{Word: prefix + name, Values: []string{value.address()}, Number: value.line})
		}
	}
	if inside, there := options.setting("ssl_opts"); there {
		lines = append(lines, rabbitOptions(prefix, inside)...)
	}
	return lines
}

// rabbitPorts reads "[5671, {"127.0.0.1", 5672}]".
func rabbitPorts(prefix string, ports erlangTerm) (lines []Line) {
	for i, item := range ports.items {
		value := item.text
		if item.kind == erlangTuple && len(item.items) >= 2 {
			value = net.JoinHostPort(item.items[0].address(), item.items[1].text)
		}
		lines = append(lines, Line{Word: prefix + strconv.Itoa(i+1), Values: []string{value}, Number: item.line})
	}
	return lines
}

// rabbitOldPages reads the management pages' older form, with "{ssl, true}".
func rabbitOldPages(prefix string, listener erlangTerm) []Line {
	if on, _ := listener.setting("ssl"); on.text != "true" {
		return nil
	}
	return rabbitOptions(prefix, listener)
}
