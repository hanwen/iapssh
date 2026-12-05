package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/oauth2"
)

// fakeIAP is an echo server speaking the IAP relay protocol with a
// single session. It drops the WebSocket once after dropAfter bytes.
type fakeIAP struct {
	t         *testing.T
	dropAfter uint64

	mu       sync.Mutex
	received uint64 // bytes received from client
	sent     []byte // everything echoed back, for replay
	dropped  bool
	connects int
}

func frame(tag uint16, payload []byte) []byte {
	b := make([]byte, 2, 2+len(payload))
	binary.BigEndian.PutUint16(b, tag)
	return append(b, payload...)
}

func u32(n int) []byte    { return binary.BigEndian.AppendUint32(nil, uint32(n)) }
func u64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func (f *fakeIAP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("Origin") != origin {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:       []string{subprotocol},
		InsecureSkipVerify: true, // Origin is not a URL
	})
	if err != nil {
		f.t.Errorf("accept: %v", err)
		return
	}
	defer conn.CloseNow()
	ctx := r.Context()
	q := r.URL.Query()

	f.mu.Lock()
	switch r.URL.Path {
	case "/v4/connect":
		if q.Get("instance") != "vm" || q.Get("port") != "22" {
			f.mu.Unlock()
			conn.Close(4047, "instance not found")
			return
		}
		f.connects++
		conn.Write(ctx, websocket.MessageBinary, frame(tagConnectSuccessSID, append(u32(3), "sid"...)))
	case "/v4/reconnect":
		ack, _ := strconv.ParseUint(q.Get("ack"), 10, 64)
		if q.Get("sid") != "sid" || ack > uint64(len(f.sent)) {
			f.mu.Unlock()
			conn.Close(4033, "bad sid")
			return
		}
		conn.Write(ctx, websocket.MessageBinary, frame(tagReconnectSuccessAck, u64(f.received)))
		for b := f.sent[ack:]; len(b) > 0; {
			n := min(len(b), maxDataFrame)
			conn.Write(ctx, websocket.MessageBinary, frame(tagData, append(u32(n), b[:n]...)))
			b = b[n:]
		}
	}
	f.mu.Unlock()

	var lastAck uint64
	for {
		_, msg, err := conn.Read(ctx)
		if err != nil {
			return
		}
		switch binary.BigEndian.Uint16(msg) {
		case tagData:
			data := msg[6:]
			f.mu.Lock()
			f.received += uint64(len(data))
			f.sent = append(f.sent, data...)
			drop := !f.dropped && f.received > f.dropAfter
			if drop {
				f.dropped = true
			}
			recv := f.received
			f.mu.Unlock()
			if drop {
				return // abrupt close, no close frame
			}
			conn.Write(ctx, websocket.MessageBinary, frame(tagData, append(u32(len(data)), data...)))
			if recv-lastAck > 64<<10 {
				conn.Write(ctx, websocket.MessageBinary, frame(tagAck, u64(recv)))
				lastAck = recv
			}
		case tagAck:
		}
	}
}

func newTestTunnel(url, instance string) *tunnel {
	return &tunnel{
		baseURL: url,
		target:  target{Project: "p", Zone: "z", Instance: instance, Interface: "nic0", Port: 22},
		ts:      oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"}),
	}
}

func TestEchoWithReconnect(t *testing.T) {
	f := &fakeIAP{t: t, dropAfter: 300 << 10}
	srv := httptest.NewServer(f)
	defer srv.Close()

	want := make([]byte, 1<<20)
	rand.New(rand.NewSource(1)).Read(want)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go func() {
		// Write in odd-sized pieces to exercise framing.
		for b := want; len(b) > 0; {
			n := min(len(b), 7777)
			inW.Write(b[:n])
			b = b[n:]
		}
	}()
	got := make(chan []byte)
	go func() {
		b := make([]byte, len(want))
		io.ReadFull(outR, b)
		inW.Close() // all echoed: end the session
		io.Copy(io.Discard, outR)
		got <- b
	}()

	tun := newTestTunnel("ws"+strings.TrimPrefix(srv.URL, "http")+"/v4", "vm")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := tun.Run(ctx, inR, outW); err != nil {
		t.Fatalf("Run: %v", err)
	}
	outW.Close()
	if b := <-got; !bytes.Equal(b, want) {
		t.Fatal("echoed data differs")
	}
	if !f.dropped {
		t.Fatal("connection was never dropped")
	}
	if f.connects != 1 {
		t.Fatalf("got %d connects, want 1 (rest should be reconnects)", f.connects)
	}
}

func TestIAPErrorIsFatal(t *testing.T) {
	srv := httptest.NewServer(&fakeIAP{t: t})
	defer srv.Close()
	tun := newTestTunnel("ws"+strings.TrimPrefix(srv.URL, "http")+"/v4", "nosuchvm")
	err := tun.Run(context.Background(), strings.NewReader(""), io.Discard)
	if err == nil || !strings.Contains(err.Error(), "4047") {
		t.Fatalf("got %v, want IAP error 4047", err)
	}
}
