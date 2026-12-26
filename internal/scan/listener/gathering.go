package listener

// Over UDP, a client's first message may come in several datagrams: a DTLS ClientHello with
// a post-quantum key share does. This file keeps them until the message is whole.

import (
	"errors"
	"net"
	"os"
	"time"

	"github.com/clavesight/clavesight/internal/scan/protocol"
)

// Limits on what is kept, as anyone can send datagrams: how many clients at a time, and how
// much of each.
const (
	maxHeld      = 100
	maxHeldBytes = 256 << 10
)

// held is what one address has sent so far.
type held struct {
	client    net.Addr
	datagrams [][]byte
	size      int    // of all of them
	message   []byte // what they amount to
	since     time.Time
}

// gathering keeps the datagrams of messages that are not whole yet.
type gathering struct {
	gatherer protocol.DatagramGatherer // nil: each datagram is a message
	timeout  time.Duration             // how long to wait for the rest of a message
	held     map[string]*held          // by the client's address and port
}

// next waits for a datagram, and gives the message that it completes: nil if it completes
// none. A message whose rest does not come in time is given as it is.
func (g *gathering) next(conn net.PacketConn, buffer []byte) (message []byte, client net.Addr, err error) {
	oldest := g.oldest()
	if g.gatherer != nil {
		var until time.Time // none: wait for ever
		if oldest != nil {
			until = oldest.since.Add(g.timeout)
		}
		if err := conn.SetReadDeadline(until); err != nil {
			return nil, nil, err
		}
	}
	n, client, err := conn.ReadFrom(buffer)
	if oldest != nil && errors.Is(err, os.ErrDeadlineExceeded) {
		delete(g.held, oldest.client.String())
		return oldest.message, oldest.client, nil
	}
	if err != nil {
		return nil, nil, err
	}
	datagram := append([]byte{}, buffer[:n]...)
	if g.gatherer == nil {
		return datagram, client, nil
	}

	address := client.String()
	h := g.held[address]
	if h == nil {
		if len(g.held) >= maxHeld {
			delete(g.held, oldest.client.String()) // make room: a real client sends its message again
		}
		h = &held{client: client, since: time.Now()}
		g.held[address] = h
	}
	h.datagrams, h.size = append(h.datagrams, datagram), h.size+len(datagram)
	message, state, reply := g.gatherer.Gather(h.datagrams)
	h.message = message
	if reply != nil {
		_, _ = conn.WriteTo(reply, client)
	}
	switch state {
	case protocol.GatheredNothing:
		delete(g.held, address)
		return nil, nil, nil
	case protocol.GatheredPart:
		if h.size < maxHeldBytes {
			return nil, nil, nil
		}
	}
	delete(g.held, address)
	return message, client, nil
}

// oldest is the message that has waited longest, or nil.
func (g *gathering) oldest() *held {
	var first *held
	for _, h := range g.held {
		if first == nil || h.since.Before(first.since) {
			first = h
		}
	}
	return first
}
