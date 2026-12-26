package vnc

// This file reads VNC clients in listening mode. The server speaks first and lists its
// security types, and the client picks one, so a client never says all that it knows. We
// offer VeNCrypt alone, and in it the kinds that use TLS: a client that takes one starts
// TLS, and its ClientHello says what it offers. Nothing is asked for that a user would
// have to type: VeNCrypt's passwords come after TLS.

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/clavesight/clavesight/internal/data/report/netreport"
	"github.com/clavesight/clavesight/internal/data/report/vncreport"
	"github.com/clavesight/clavesight/internal/scan/protocol"
	"github.com/clavesight/clavesight/internal/scan/protocols/tlsscan"
)

// Listening reads the VNC clients that connect in listening mode. It holds nothing.
type Listening struct{}

var _ protocol.StreamListener = Listening{}

func (Listening) Name() string { return netreport.ProtocolVNC }

// StartedBy: a VNC client waits for the server, so nothing tells it by what it sends.
func (Listening) StartedBy([]byte) (detected string, yes bool) { return "", false }
func (Listening) SilentReason() string                         { return "" }

// SilentPorts are those of the first ten displays.
func (Listening) SilentPorts() []string {
	return []string{"5900", "5901", "5902", "5903", "5904", "5905", "5906", "5907", "5908", "5909"}
}

// offeredSubtypes are VeNCrypt's kinds with TLS: those that need no password first, and
// those with a certificate before the anonymous ones, as clients take the first they know.
var offeredSubtypes = []uint32{260, 261, 262, 257, 258, 259}

// ReadClient plays the server up to the start of TLS, and reads the ClientHello.
func (Listening) ReadClient(report *netreport.Client, in *bufio.Reader, out io.Writer) {
	said, err := acceptTLS(in, out)
	report.StartTLSTranscript = said
	if err != nil {
		report.Problems = append(report.Problems, err.Error())
		return
	}
	report.TLS = tlsscan.ScanClient(in, out)
	report.TLS.Notes = append(report.TLS.Notes,
		"A VNC client does not say which other security types it accepts. Many also accept a connection that is not encrypted, if the server offers one.")
}

// acceptTLS gets a VNC client to start TLS. said is the conversation, for the report.
func acceptTLS(in io.Reader, out io.Writer) (said []string, err error) {
	said = []string{}
	const greeting = "RFB 003.008\n"
	if _, err := io.WriteString(out, greeting); err != nil {
		return said, err
	}
	said = append(said, "server: "+strings.TrimSpace(greeting))
	answer, err := readBytes(in, len(greeting))
	if err != nil {
		return said, fmt.Errorf("the client sent no VNC version: %w", err)
	}
	var major, minor int
	if _, err := fmt.Sscanf(string(answer), "RFB %03d.%03d\n", &major, &minor); err != nil {
		return said, errors.New("the client's answer is not a VNC version")
	}
	said = append(said, fmt.Sprintf("client: RFB %03d.%03d", major, minor))
	if major < 3 || major == 3 && minor < 7 {
		return said, errors.New("the client speaks a VNC version from before security types could be chosen (3.7), so it cannot use TLS")
	}

	if _, err := out.Write([]byte{1, vncreport.TypeVeNCrypt}); err != nil {
		return said, err
	}
	said = append(said, "server: security types: VeNCrypt")
	chosen, err := readBytes(in, 1)
	if err != nil {
		return said, errors.New("the client left when it was offered VeNCrypt alone: it does not know VNC's TLS, or is set not to use it")
	}
	if chosen[0] != vncreport.TypeVeNCrypt {
		return said, fmt.Errorf("the client chose security type %d, which was not offered", chosen[0])
	}
	if _, err := out.Write([]byte{0, 2}); err != nil {
		return said, err
	}
	version, err := readBytes(in, 2)
	if err != nil {
		return said, fmt.Errorf("the client sent no VeNCrypt version: %w", err)
	}
	said = append(said, fmt.Sprintf("client: VeNCrypt %d.%d", version[0], version[1]))
	if version[0] != 0 || version[1] != 2 {
		_, _ = out.Write([]byte{255})
		return said, errors.New("the client does not speak VeNCrypt 0.2")
	}

	offer, names := []byte{0, byte(len(offeredSubtypes))}, []string{} // 0: the version is accepted
	for _, subtype := range offeredSubtypes {
		offer = binary.BigEndian.AppendUint32(offer, subtype)
		names = append(names, vncreport.DescribeSubtype(subtype).Name)
	}
	if _, err := out.Write(offer); err != nil {
		return said, err
	}
	said = append(said, "server: "+strings.Join(names, ", "))
	subtype, err := readUint32(in)
	if err != nil {
		return said, errors.New("the client left when it was offered VeNCrypt's kinds of TLS: it accepts none of them")
	}
	if !slices.Contains(offeredSubtypes, subtype) {
		_, _ = out.Write([]byte{0})
		return said, fmt.Errorf("the client chose VeNCrypt subtype %d, which was not offered", subtype)
	}
	said = append(said, "client: "+vncreport.DescribeSubtype(subtype).Name)
	_, err = out.Write([]byte{1}) // accepted: TLS starts
	return said, err
}
