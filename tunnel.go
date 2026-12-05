package main

// Client for the IAP TCP forwarding protocol ("relay.tunnel.cloudproxy.app"),
// as spoken by "gcloud compute start-iap-tunnel".
//
// Every WebSocket message is a binary frame starting with a big-endian
// uint16 tag:
//
//	CONNECT_SUCCESS_SID   0x0001  uint32 len, session ID
//	RECONNECT_SUCCESS_ACK 0x0002  uint64 bytes the server has received
//	DATA                  0x0004  uint32 len, data (len <= 16384)
//	ACK                   0x0007  uint64 bytes received
//
// Both sides ACK the total number of bytes received. If the WebSocket
// breaks, the client reconnects with the session ID and its ACK
// count, the server replies with its own count, and the client resends
// whatever the server has not acknowledged.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/oauth2"
)

const (
	defaultTunnelURL = "wss://tunnel.cloudproxy.app/v4"
	subprotocol      = "relay.tunnel.cloudproxy.app"
	origin           = "bot:iap-tunneler"
	userAgent        = "iapssh/0.1"

	tagConnectSuccessSID   = 0x0001
	tagReconnectSuccessAck = 0x0002
	tagData                = 0x0004
	tagAck                 = 0x0007

	maxDataFrame = 16384
	// Send an ACK once this many received bytes are unacknowledged.
	ackThreshold = 2 * maxDataFrame
	// Stop reading input while this many sent bytes are unacknowledged.
	maxUnacked = 1 << 20

	maxReconnects = 5
)

type target struct {
	Project   string
	Zone      string
	Instance  string
	Interface string
	Port      int
}

type tunnel struct {
	baseURL string
	target  target
	ts      oauth2.TokenSource
	verbose bool

	sid string

	// Owned by the writer loop.
	unacked     []byte // sent, not yet acknowledged by the server
	serverAcked uint64 // bytes the server acknowledged

	received  atomic.Uint64 // bytes received; written by the reader goroutine
	recvAcked atomic.Uint64 // last ACK value sent; written by the writer loop
}

// fatalError is an error that reconnecting will not fix.
type fatalError struct{ err error }

func (e *fatalError) Error() string { return e.err.Error() }
func (e *fatalError) Unwrap() error { return e.err }

var (
	errInputEOF     = errors.New("input closed")
	errRemoteClosed = errors.New("remote closed connection")
)

func (t *tunnel) logf(format string, args ...any) {
	if t.verbose {
		log.Printf(format, args...)
	}
}

func (t *tunnel) dial(ctx context.Context, path string, q url.Values) (*websocket.Conn, error) {
	tok, err := t.ts.Token()
	if err != nil {
		return nil, &fatalError{fmt.Errorf("getting access token: %v", err)}
	}
	u := t.baseURL + "/" + path + "?" + q.Encode()
	h := http.Header{}
	h.Set("Authorization", "Bearer "+tok.AccessToken)
	h.Set("Origin", origin)
	h.Set("User-Agent", userAgent)

	t.logf("dialing %s", u)
	conn, resp, err := websocket.Dial(ctx, u, &websocket.DialOptions{
		HTTPHeader:   h,
		Subprotocols: []string{subprotocol},
	})
	if err != nil {
		if resp != nil && resp.Body != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
			err = fmt.Errorf("%v: %s", err, body)
			if resp.StatusCode >= 400 && resp.StatusCode < 500 {
				err = &fatalError{err}
			}
		}
		return nil, err
	}
	conn.SetReadLimit(1 << 20)
	return conn, nil
}

// readControl reads the first frame of a connection, which must have tag want.
func readControl(ctx context.Context, conn *websocket.Conn, want uint16) ([]byte, error) {
	_, msg, err := conn.Read(ctx)
	if err != nil {
		return nil, classify(err)
	}
	if len(msg) < 2 {
		return nil, &fatalError{errors.New("short frame")}
	}
	if tag := binary.BigEndian.Uint16(msg); tag != want {
		return nil, &fatalError{fmt.Errorf("got tag %#x, want %#x", tag, want)}
	}
	return msg[2:], nil
}

func (t *tunnel) connect(ctx context.Context) (*websocket.Conn, error) {
	q := url.Values{}
	q.Set("project", t.target.Project)
	q.Set("zone", t.target.Zone)
	q.Set("instance", t.target.Instance)
	q.Set("interface", t.target.Interface)
	q.Set("port", strconv.Itoa(t.target.Port))
	conn, err := t.dial(ctx, "connect", q)
	if err != nil {
		return nil, err
	}
	p, err := readControl(ctx, conn, tagConnectSuccessSID)
	if err == nil && (len(p) < 4 || len(p)-4 < int(binary.BigEndian.Uint32(p))) {
		err = &fatalError{errors.New("malformed CONNECT_SUCCESS_SID")}
	}
	if err != nil {
		conn.CloseNow()
		return nil, err
	}
	t.sid = string(p[4 : 4+binary.BigEndian.Uint32(p)])
	t.logf("connected, sid %q", t.sid)
	return conn, nil
}

func (t *tunnel) reconnect(ctx context.Context) (*websocket.Conn, error) {
	q := url.Values{}
	q.Set("sid", t.sid)
	q.Set("ack", strconv.FormatUint(t.received.Load(), 10))
	q.Set("zone", t.target.Zone)
	conn, err := t.dial(ctx, "reconnect", q)
	if err != nil {
		return nil, err
	}
	p, err := readControl(ctx, conn, tagReconnectSuccessAck)
	if err == nil && len(p) < 8 {
		err = &fatalError{errors.New("malformed RECONNECT_SUCCESS_ACK")}
	}
	if err == nil {
		err = t.handleAck(binary.BigEndian.Uint64(p))
	}
	if err != nil {
		conn.CloseNow()
		return nil, err
	}
	t.recvAcked.Store(t.received.Load())
	t.logf("reconnected, server acked %d, resending %d bytes", t.serverAcked, len(t.unacked))
	for b := t.unacked; len(b) > 0; {
		n := min(len(b), maxDataFrame)
		if err := writeData(ctx, conn, b[:n]); err != nil {
			conn.CloseNow()
			return nil, classify(err)
		}
		b = b[n:]
	}
	return conn, nil
}

func (t *tunnel) handleAck(v uint64) error {
	if v < t.serverAcked || v-t.serverAcked > uint64(len(t.unacked)) {
		return &fatalError{fmt.Errorf("bogus ack %d (acked %d, unacked %d)", v, t.serverAcked, len(t.unacked))}
	}
	t.unacked = t.unacked[v-t.serverAcked:]
	if len(t.unacked) == 0 {
		t.unacked = nil // release the backing array
	}
	t.serverAcked = v
	return nil
}

func writeData(ctx context.Context, conn *websocket.Conn, data []byte) error {
	buf := make([]byte, 6+len(data))
	binary.BigEndian.PutUint16(buf, tagData)
	binary.BigEndian.PutUint32(buf[2:], uint32(len(data)))
	copy(buf[6:], data)
	return conn.Write(ctx, websocket.MessageBinary, buf)
}

func (t *tunnel) writeAck(ctx context.Context, conn *websocket.Conn) error {
	v := t.received.Load()
	if v == t.recvAcked.Load() {
		return nil
	}
	var buf [10]byte
	binary.BigEndian.PutUint16(buf[:], tagAck)
	binary.BigEndian.PutUint64(buf[2:], v)
	if err := conn.Write(ctx, websocket.MessageBinary, buf[:]); err != nil {
		return err
	}
	t.recvAcked.Store(v)
	return nil
}

// classify turns a websocket error into errRemoteClosed, a fatalError
// or a retryable error.
func classify(err error) error {
	var fe *fatalError
	if errors.As(err, &fe) {
		return err
	}
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		switch {
		case ce.Code == websocket.StatusNormalClosure:
			return errRemoteClosed
		case ce.Code >= 4000 && ce.Code < 5000:
			// IAP-specific errors (permission denied, instance not
			// found, ...); retrying will not help.
			return &fatalError{fmt.Errorf("IAP error %d: %s", ce.Code, ce.Reason)}
		}
	}
	return err
}

// pump runs one WebSocket connection until it fails, the input ends,
// or the remote side closes.
func (t *tunnel) pump(ctx context.Context, conn *websocket.Conn, chunks <-chan []byte, out io.Writer) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	acks := make(chan uint64)
	ackNeeded := make(chan struct{}, 1)
	readErr := make(chan error, 1)
	readerDone := make(chan struct{})
	defer func() {
		cancel()
		conn.CloseNow()
		<-readerDone
	}()

	go func() {
		defer close(readerDone)
		readErr <- t.readLoop(ctx, conn, out, acks, ackNeeded)
	}()

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		var in <-chan []byte
		if len(t.unacked) < maxUnacked {
			in = chunks
		}
		var err error
		select {
		case c, ok := <-in:
			if !ok {
				return errInputEOF
			}
			t.unacked = append(t.unacked, c...)
			err = writeData(ctx, conn, c)
		case v := <-acks:
			err = t.handleAck(v)
		case <-ackNeeded:
			err = t.writeAck(ctx, conn)
		case <-ticker.C:
			err = t.writeAck(ctx, conn)
		case err = <-readErr:
		}
		if err != nil {
			return classify(err)
		}
	}
}

func (t *tunnel) readLoop(ctx context.Context, conn *websocket.Conn, out io.Writer, acks chan<- uint64, ackNeeded chan<- struct{}) error {
	for {
		_, msg, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		if len(msg) < 2 {
			return &fatalError{errors.New("short frame")}
		}
		switch tag := binary.BigEndian.Uint16(msg); tag {
		case tagData:
			if len(msg) < 6 || uint64(len(msg)-6) < uint64(binary.BigEndian.Uint32(msg[2:])) {
				return &fatalError{errors.New("malformed DATA frame")}
			}
			data := msg[6 : 6+binary.BigEndian.Uint32(msg[2:])]
			if _, err := out.Write(data); err != nil {
				return &fatalError{fmt.Errorf("writing output: %v", err)}
			}
			if t.received.Add(uint64(len(data)))-t.recvAcked.Load() >= ackThreshold {
				select {
				case ackNeeded <- struct{}{}:
				default:
				}
			}
		case tagAck:
			if len(msg) < 10 {
				return &fatalError{errors.New("malformed ACK frame")}
			}
			select {
			case acks <- binary.BigEndian.Uint64(msg[2:]):
			case <-ctx.Done():
				return ctx.Err()
			}
		default:
			t.logf("ignoring frame with tag %#x", tag)
		}
	}
}

func readChunks(in io.Reader) <-chan []byte {
	ch := make(chan []byte)
	go func() {
		defer close(ch)
		for {
			buf := make([]byte, maxDataFrame)
			n, err := in.Read(buf)
			if n > 0 {
				ch <- buf[:n]
			}
			if err != nil {
				return
			}
		}
	}()
	return ch
}

// Run copies in to the remote port and the remote port to out until
// either side closes.
func (t *tunnel) Run(ctx context.Context, in io.Reader, out io.Writer) error {
	conn, err := t.connect(ctx)
	if err != nil {
		return err
	}
	chunks := readChunks(in)
	for {
		err := t.pump(ctx, conn, chunks, out)
		switch {
		case errors.Is(err, errInputEOF):
			conn.Close(websocket.StatusNormalClosure, "")
			return nil
		case errors.Is(err, errRemoteClosed):
			return nil
		case ctx.Err() != nil:
			return ctx.Err()
		}
		var fe *fatalError
		if errors.As(err, &fe) {
			return err
		}
		t.logf("connection lost: %v", err)

		conn = nil
		for attempt := 0; attempt < maxReconnects && conn == nil; attempt++ {
			select {
			case <-time.After(time.Duration(1<<attempt) * 100 * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
			conn, err = t.reconnect(ctx)
			if err != nil {
				t.logf("reconnect: %v", err)
				if errors.As(err, &fe) {
					return err
				}
			}
		}
		if conn == nil {
			return fmt.Errorf("giving up after %d reconnect attempts: %v", maxReconnects, err)
		}
	}
}
