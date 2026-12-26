package servicesettings

import "testing"

// MongoDB's TLS counts only if it is switched on, and is this machine's own unless
// told to listen elsewhere.
func TestMongoDB(t *testing.T) {
	const program = "/usr/bin/mongod"
	for text, want := range map[string]string{
		"net:\n  bindIp: 0.0.0.0\n  tls:\n    mode: requireTLS\n    disabledProtocols: TLS1_0,TLS1_3\n": "net.tls.disabledProtocols TLS1_0,TLS1_3 restricts",
		"net:\n  tls:\n    mode: requireTLS\n    disabledProtocols: TLS1_3\n":                           "net.tls.disabledProtocols TLS1_3 local restricts",
		"net:\n  bindIpAll: true\n  ssl: {mode: allowSSL, disabledProtocols: \"TLS1_0,TLS1_1\"}\n":      "net.ssl.disabledProtocols TLS1_0,TLS1_1",
		"net.bindIpAll: true\nnet.tls.mode: preferTLS\nnet.tls.disabledProtocols: TLS1_3\n":             "net.tls.disabledProtocols TLS1_3 restricts",
	} {
		expect(t, text, map[string]string{program: "", "/etc/mongod.conf": text}, want)
	}
	expect(t, "ciphers", map[string]string{program: "", "/etc/mongod.conf": "net: {bindIpAll: true, tls: {mode: requireTLS}}\nsetParameter:\n  opensslCipherConfig: HIGH\n"},
		"setParameter.opensslCipherConfig HIGH")
	const off = "net:\n  tls:\n    disabledProtocols: TLS1_3\n"
	expect(t, "no mode", map[string]string{program: "", "/etc/mongod.conf": off})
	expect(t, "disabled", map[string]string{program: "", "/etc/mongod.conf": off + "    mode: disabled\n"})
	expect(t, "not installed", map[string]string{"/etc/mongod.conf": off + "    mode: requireTLS\n"})
}

// RabbitMQ's lists have a line for each value, and Erlang decides the groups.
// RabbitMQ's settings written in Erlang, and how they go with rabbitmq.conf.
func TestRabbitMQErlangFiles(t *testing.T) {
	const program, now = "/opt/rabbitmq/sbin/rabbitmq-server", "/usr/lib/erlang/lib/ssl-11.8/x"
	const main, advanced, old = "/etc/rabbitmq/rabbitmq.conf", "/etc/rabbitmq/advanced.config", "/etc/rabbitmq/rabbitmq.config"
	with := func(files ...string) map[string]string {
		all := map[string]string{program: "", now: ""}
		for i := 0; i < len(files); i += 2 {
			all[files[i]] = files[i+1]
		}
		return all
	}
	const conf = "listeners.ssl.default = 5671\nssl_options.versions.1 = tlsv1.2\nssl_options.versions.2 = tlsv1.3\nssl_options.supported_groups.1 = x25519\n"
	expect(t, "it replaces all of ssl_options", with(main, conf, advanced, "%% ours\n[{rabbit, [{ssl_options, [{versions, ['tlsv1.2']}]}]}]."),
		"ssl_options.versions tlsv1.2 restricts")
	expect(t, "it replaces the ports", with(main, conf, advanced, `[{rabbit, [{ssl_listeners, []}]}].`))
	expect(t, "both count", with(main, conf, advanced, `[{rabbitmq_management, [{ssl_config, [{port, 15671}, {ip, "::1"}, {versions, ['tlsv1.2']}]}]}].`),
		"ssl_options.versions tlsv1.2 tlsv1.3", "ssl_options.supported_groups x25519 restricts", "management.ssl.versions tlsv1.2 local restricts")
	expect(t, "alone", with(advanced, `[{rabbit, [{ssl_listeners, [{"127.0.0.1", 5671}, {{127,0,0,1}, 5672}]}, {ssl_options, [{supported_groups, [x25519, secp256r1]}]}]}].`),
		"ssl_options.supported_groups x25519 secp256r1 local restricts")
	expect(t, "the old file hides the others", with(main, conf, advanced, `[{rabbit, [{ssl_listeners, [5671]}]}].`, old, `[{rabbit, [{ssl_listeners, [5671]}, {ssl_options, [{versions, ['tlsv1.3']}]}]}].`),
		"ssl_options.versions tlsv1.3")
	expect(t, "the pages' older form", with(old, `[{rabbitmq_management, [{listener, [{port, 15671}, {ssl, true}, {ssl_opts, [{versions, ['tlsv1.2']}]}]}]}].`),
		"management.ssl.versions tlsv1.2 restricts")
	expect(t, "the pages without TLS", with(old, `[{rabbitmq_management, [{listener, [{port, 15672}, {ssl_opts, [{versions, ['tlsv1.2']}]}]}]}].`))
	expect(t, "measurements", with(advanced, `[{rabbitmq_prometheus, [{ssl_config, [{port, 15691}, {ssl_opts, [{versions, ['tlsv1.2']}]}]}]}].`),
		"prometheus.ssl.versions tlsv1.2 restricts")
	expect(t, "damaged", with(main, conf, advanced, "[{rabbit, [{ssl_options, [{versions"), "ssl_options.versions tlsv1.2 tlsv1.3", "ssl_options.supported_groups x25519 restricts")
}

func TestRabbitMQ(t *testing.T) {
	const program, main, more = "/opt/rabbitmq/sbin/rabbitmq-server", "/etc/rabbitmq/rabbitmq.conf", "/etc/rabbitmq/conf.d/90.conf"
	const old, now = "/opt/erlang/lib/erlang/lib/ssl-11.2.12.16/x", "/usr/lib/erlang/lib/ssl-11.8/x"
	const oldGroups = "Erlang's TLS library ssl 11.2.12.16"
	const on = "listeners.ssl.default = 5671\n"
	expect(t, "an older Erlang", map[string]string{program: "", old: "", main: on}, oldGroups+" default restricts")
	expect(t, "Erlang 29", map[string]string{program: "", now: "", main: on})
	const crypto = "/usr/lib/erlang/lib/crypto-5.11/priv/lib/crypto.so"
	expect(t, "Erlang 29, a new OpenSSL", map[string]string{program: "", now: "", crypto: "atom_mlkem768", main: on})
	expect(t, "Erlang 29, an old OpenSSL", map[string]string{program: "", now: "", crypto: "x25519", main: on},
		"Erlang's TLS library ssl 11.8, with an OpenSSL older than 3.5 default restricts")
	expect(t, "two Erlangs", map[string]string{program: "", now: "", old: "", main: on})
	expect(t, "no TLS", map[string]string{program: "", old: "", main: "listeners.tcp.default = 5672\nssl_options.versions.1 = tlsv1.2\n"})
	expect(t, "not installed", map[string]string{old: "", main: on})
	expect(t, "versions", map[string]string{program: "", now: "", main: on + "ssl_options.versions.1 = tlsv1.2\nssl_options.versions.2 = tlsv1.3\n"},
		"ssl_options.versions tlsv1.2 tlsv1.3")
	expect(t, "a later file", map[string]string{program: "", now: "", main: on + "ssl_options.versions.1 = tlsv1.3\n", more: "ssl_options.versions.1 = tlsv1.2\n"},
		"ssl_options.versions tlsv1.2 restricts")
	expect(t, "groups", map[string]string{program: "", now: "", main: on + "ssl_options.supported_groups.1 = x25519\nssl_options.supported_groups.2 = secp256r1\n"},
		"ssl_options.supported_groups x25519 secp256r1 restricts")
	expect(t, "ML-KEM named", map[string]string{program: "", now: "", main: on + "ssl_options.supported_groups.1 = x25519mlkem768\n"},
		"ssl_options.supported_groups x25519mlkem768")
	expect(t, "this machine only", map[string]string{program: "", old: "", main: "listeners.ssl.1 = 127.0.0.1:5671\nlisteners.ssl.2 = [::1]:5671\n"},
		oldGroups+" default local restricts")
	expect(t, "the management pages", map[string]string{program: "", old: "",
		main: "listeners.ssl.1 = 127.0.0.1:5671\nmanagement.ssl.port = 15671\nmanagement.ssl.versions.1 = tlsv1.2\n"},
		"management.ssl.versions tlsv1.2 restricts", oldGroups+" default restricts")
	expect(t, "a plugin's port follows the main settings", map[string]string{program: "", now: "",
		main: "mqtt.listeners.ssl.default = 8883\nssl_options.versions.1 = tlsv1.2\n"}, "ssl_options.versions tlsv1.2 restricts")
	expect(t, "a plugin's web port has its own", map[string]string{program: "", now: "",
		main: "web_mqtt.ssl.port = 15676\nweb_stomp.ssl.port = 15673\nweb_stomp.ssl.ip = 127.0.0.1\nssl_options.versions.1 = tlsv1.2\n" +
			"web_mqtt.ssl.versions.1 = tlsv1.2\nweb_stomp.ssl.versions.1 = tlsv1.1\n"},
		"web_mqtt.ssl.versions tlsv1.2 restricts", "web_stomp.ssl.versions tlsv1.1 local restricts")
}
