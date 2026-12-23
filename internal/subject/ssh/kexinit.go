package ssh

// This file reads the server's opening messages, which list every
// algorithm the server is willing to use.
//
// An SSH connection starts like this (RFC 4253):
//
//  1. Each side sends a text line, its "banner", for example
//     "SSH-2.0-OpenSSH_9.9". The server may send other text lines first.
//  2. Each side sends a KEXINIT ("key exchange init") message. It is not
//     encrypted, and it lists, in order of preference, the algorithms the
//     sender supports for key exchange, host keys, encryption and so on.
//
// So, unlike TLS, we do not have to probe one algorithm at a time: the
// server tells us everything in one message. We read it and hang up.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/clavesight/clavesight/internal/data/report/sshreport"
	"github.com/clavesight/clavesight/internal/util/connect"
)

// clientBanner is the banner we send. Servers expect one before they reply.
const clientBanner = "SSH-2.0-clavesight\r\n"

// messageKexInit is the SSH message number of KEXINIT.
const messageKexInit = 20

// kexInit holds the lists from a KEXINIT message: key exchange, host key,
// then the ciphers, MACs and compression, each given for both directions.
// (The message ends with two language lists, which are always empty in
// practice and say nothing about cryptography, so they are not kept.)
type kexInit struct {
	KeyExchangeAlgorithms     []string
	HostKeyAlgorithms         []string
	EncryptionClientToServer  []string
	EncryptionServerToClient  []string
	MACClientToServer         []string
	MACServerToClient         []string
	CompressionClientToServer []string
	CompressionServerToClient []string
}

// readServerHello connects to the server, swaps banners and reads the
// server's KEXINIT message. It returns the server's banner too.
func readServerHello(via connect.Way, address string, timeout time.Duration) (string, *kexInit, error) {
	conn, err := connect.Dial(via, "tcp", address, timeout)
	if err != nil {
		return "", nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return "", nil, err
	}

	// Send our banner straight away. Both sides may send at once.
	if _, err := conn.Write([]byte(clientBanner)); err != nil {
		return "", nil, err
	}

	// One reader for everything we receive, so no bytes are lost between
	// reading the banner and reading the message after it.
	reader := bufio.NewReader(conn)

	banner, err := readBanner(reader)
	if err != nil {
		return "", nil, err
	}
	if !strings.HasPrefix(banner, "SSH-2.0-") && !strings.HasPrefix(banner, "SSH-1.99-") {
		return banner, nil, fmt.Errorf("server only speaks SSH version 1 (banner %q), which Clavesight does not decode", banner)
	}

	payload, err := readPacket(reader)
	if err != nil {
		return banner, nil, err
	}
	kex, err := parseKexInit(payload)
	return banner, kex, err
}

// maxBannerLine is the longest SSH banner line there can be: RFC 4253 says
// 255 characters, including the line ending. A longer one is not a real
// banner, and reading it without a limit would let a hostile server make
// us hold as much as it likes.
const maxBannerLine = 255

// readBanner reads text lines until one starts with "SSH-", and returns
// that line without its line ending. Lines before the banner may be any
// text, but none may be longer than the reader's buffer (4096 bytes), and
// the banner itself no longer than maxBannerLine.
func readBanner(reader *bufio.Reader) (string, error) {
	// RFC 4253 lets a server send other lines first; allow a reasonable
	// number of them.
	for i := 0; i < 50; i++ {
		// ReadSlice stops with an error if the line does not fit in the
		// buffer, so memory use is bounded.
		raw, err := reader.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				return "", errors.New("did not receive an SSH banner: a line was far too long")
			}
			return "", fmt.Errorf("did not receive an SSH banner: %w", err)
		}
		line := strings.TrimRight(string(raw), "\r\n")
		if line == sshreport.RefusalGreeting {
			return "", fmt.Errorf("the server refused the connection (%q). %s", line, sshreport.RefusalAdvice)
		}
		if strings.HasPrefix(line, "SSH-") {
			if len(raw) > maxBannerLine {
				return "", errors.New("the SSH banner is longer than the 255 characters RFC 4253 allows")
			}
			return line, nil
		}
	}
	return "", errors.New("did not receive an SSH banner")
}

// readPacket reads one unencrypted SSH packet and returns its payload. It
// is used for the server's KEXINIT and, in listening mode, the client's.
//
// The layout is: 4-byte packet length, 1-byte padding length, the payload,
// then the padding (random bytes we throw away).
func readPacket(reader *bufio.Reader) ([]byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(reader, header); err != nil {
		return nil, fmt.Errorf("could not read the KEXINIT message: %w", err)
	}
	packetLength := int(header[0])<<24 | int(header[1])<<16 | int(header[2])<<8 | int(header[3])
	paddingLength := int(header[4])

	// RFC 4253 says packets of up to 35000 bytes must be handled. Anything
	// bigger, or too small to hold the padding, is not a real packet.
	if packetLength > 35000 || packetLength < paddingLength+1 {
		return nil, fmt.Errorf("received a malformed SSH packet (length %d)", packetLength)
	}

	rest := make([]byte, packetLength-1) // the padding length byte is already read
	if _, err := io.ReadFull(reader, rest); err != nil {
		return nil, fmt.Errorf("could not read the KEXINIT message: %w", err)
	}
	return rest[:len(rest)-paddingLength], nil
}

// parseKexInit reads the algorithm lists out of a KEXINIT message, from a
// server or (in listening mode) a client.
//
// The layout is: message number (20), 16 random bytes, then ten lists, each
// written as a 4-byte length and a comma-separated string. The first two
// lists are the ones we want.
func parseKexInit(payload []byte) (*kexInit, error) {
	if len(payload) < 17 || payload[0] != messageKexInit {
		return nil, errors.New("the other side did not send a KEXINIT message")
	}
	rest := payload[17:]

	// The eight lists, in the order RFC 4253 gives them.
	lists := [][]string{}
	for i := 0; i < 8; i++ {
		if len(rest) < 4 {
			return nil, errors.New("the KEXINIT message is too short")
		}
		length := int(rest[0])<<24 | int(rest[1])<<16 | int(rest[2])<<8 | int(rest[3])
		if length < 0 || length > len(rest)-4 { // (negative: a huge one, on a 32-bit computer)
			return nil, errors.New("the KEXINIT message is too short")
		}
		lists = append(lists, splitNameList(string(rest[4:4+length])))
		rest = rest[4+length:]
	}

	return &kexInit{
		KeyExchangeAlgorithms:     lists[0],
		HostKeyAlgorithms:         lists[1],
		EncryptionClientToServer:  lists[2],
		EncryptionServerToClient:  lists[3],
		MACClientToServer:         lists[4],
		MACServerToClient:         lists[5],
		CompressionClientToServer: lists[6],
		CompressionServerToClient: lists[7],
	}, nil
}

// splitNameList splits an SSH comma-separated list. An empty string gives
// an empty list.
func splitNameList(list string) []string {
	if list == "" {
		return []string{}
	}
	return strings.Split(list, ",")
}
