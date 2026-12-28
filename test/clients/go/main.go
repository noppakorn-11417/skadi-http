// Go's own TLS: every group, many requests on one connection, many connections with tickets, and at the end a crowd that is difficult. It cuts what it
// says where it likes, ends its side early, and is gone all of a sudden. The rule is that of ../../../sim: every answer has to be right to the
// byte, and nobody loses one without a reason.
//
//	go run . <folder> <port> [openssl]
//	go run . crowd <address> <connections at once> <seconds> [tls]
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func says(what string, good bool, format string, a ...any) {
	word := "ok"
	if !good { word = "WRONG" }
	fmt.Printf("%-8s%-46s %s\n", word, runtime.Version()+", "+what, fmt.Sprintf(format, a...))
}

func get(c net.Conn, in *bufio.Reader, path string) (int, error) {
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nhost: a\r\n\r\n", path)
	res, err := http.ReadResponse(in, nil)
	if err != nil { return 0, err }
	n, err := io.Copy(io.Discard, res.Body)
	return int(n), err
}

func main() {
	if os.Args[1] == "crowd" {
		many, _ := strconv.Atoi(os.Args[3])
		seconds, _ := strconv.Atoi(os.Args[4])
		if !crowd(os.Args[2], many, seconds, 1<<40, len(os.Args) > 5) { os.Exit(1) }
		return
	}
	folder, port := os.Args[1], os.Args[2]
	number, _ := strconv.Atoi(port)
	pem, _ := os.ReadFile(folder + "/both.pem")
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	groups := map[tls.CurveID]string{4588: "X25519 and ML-KEM together", tls.X25519: "X25519", tls.CurveP256: "P-256"}
	if len(os.Args) > 3 && os.Args[3] == "no" { delete(groups, 4588) }                             // the server does not know it
	for g, name := range groups {
		c, err := tls.Dial("tcp", "localhost:"+port, &tls.Config{RootCAs: pool, CurvePreferences: []tls.CurveID{g}, NextProtos: []string{"http/1.1"}})
		if err != nil && strings.Contains(err.Error(), "unsupported curve") { continue }       // this Go is too old for it
		if err != nil { says(name, false, "%v", err); continue }
		st, sum, in := c.ConnectionState(), 0, bufio.NewReader(c)
		for i := 0; i < 20 && err == nil; i++ { var n int; n, err = get(c, in, "/big/100000/3"); sum += n }
		says(name, err == nil && sum == 2000000 && st.Version == tls.VersionTLS13 && st.NegotiatedProtocol == "http/1.1", "20 answers, %d bytes, %s %v", sum, tls.CipherSuiteName(st.CipherSuite), err)
		c.Close()
	}
	for _, name := range []string{"localhost", "c.test"} {
		start, again, bad := time.Now(), atomic.Int64{}, atomic.Int64{}
		cache := tls.NewLRUClientSessionCache(64)
		var all sync.WaitGroup
		for w := 0; w < 8; w++ {
			all.Add(1)
			go func() {
				defer all.Done()
				for i := 0; i < 125; i++ {
					c, err := tls.Dial("tcp", "localhost:"+port, &tls.Config{RootCAs: pool, ServerName: name, ClientSessionCache: cache})
					if err != nil { bad.Add(1); continue }
					if n, err := get(c, bufio.NewReader(c), "/now/7"); n != 5 || err != nil { bad.Add(1) }
					if c.ConnectionState().DidResume { again.Add(1) }
					c.Close()
				}
			}()
		}
		all.Wait()
		says("1,000 connections, "+name, bad.Load() == 0 && again.Load() > 900, "%d failed, %d came with a ticket, %.2f s", bad.Load(), again.Load(), time.Since(start).Seconds())
	}
	// Not more, because a system has only so many ports for clients, and keeps each one for a while after its connection.
	crowd("127.0.0.1:"+port, 60, 4, 2500, true)
	crowd("127.0.0.1:"+strconv.Itoa(number-1), 60, 4, 2500, false)
}

func big(id uint32, n int) []byte {
	b := make([]byte, n)
	for i := range b { b[i] = byte(33 + (uint32(i)*7+(uint32(i)>>5)+id*31)%90) }
	return b
}

type want struct { status int; body []byte }

type crowded struct {
	answers, wrong, gone, again atomic.Int64
	next    atomic.Uint32
	first   sync.Once
	tickets tls.ClientSessionCache
	tls     bool
}

func (x *crowded) bad(format string, a ...any) { x.wrong.Add(1); x.first.Do(func() { fmt.Printf("WRONG   "+format+"\n", a...) }) }

// cutter writes the records in pieces.
type cutter struct { net.Conn; r *rand.Rand }
func (c cutter) Write(b []byte) (n int, err error) {
	for n < len(b) {
		k := len(b) - n
		if c.r.Intn(4) == 0 { k = 1 + c.r.Intn(k) }
		m, err := c.Conn.Write(b[n : n+k])
		n += m
		if err != nil { return n, err }
	}
	return n, nil
}

func (x *crowded) one(address string, r *rand.Rand) {
	raw, err := net.Dial("tcp", address)
	if err != nil { x.bad("%v", err); return }
	c := raw
	if x.tls {
		t := tls.Client(cutter{raw, rand.New(rand.NewSource(r.Int63()))}, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", ClientSessionCache: x.tickets, NextProtos: []string{"http/1.1"}})
		c = t
		c.SetDeadline(time.Now().Add(20 * time.Second))
		if err := t.Handshake(); err != nil { x.bad("handshake: %v", err); raw.Close(); return }
		if t.ConnectionState().DidResume { x.again.Add(1) }
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	var script bytes.Buffer
	var wants []want
	for i := 0; i < 1+r.Intn(6); i++ {
		id := x.next.Add(1) % 1000000
		switch r.Intn(6) {
		case 0, 1:
			fmt.Fprintf(&script, "GET /now/%d HTTP/1.1\r\nhost: a\r\n\r\n", id)
			wants = append(wants, want{200, []byte("now " + strconv.Itoa(int(id)))})
		case 2:
			fmt.Fprintf(&script, "GET /wait/%d/%d HTTP/1.1\r\nhost: a\r\n\r\n", r.Intn(20000), id)
			wants = append(wants, want{200, []byte("wait " + strconv.Itoa(int(id)))})
		case 3:
			n := 1 + r.Intn(300000)
			fmt.Fprintf(&script, "GET /big/%d/%d HTTP/1.1\r\nhost: a\r\n\r\n", n, id)
			wants = append(wants, want{200, big(id, n)})
		case 4:
			body := big(id, r.Intn(5000))
			fmt.Fprintf(&script, "POST /echo HTTP/1.1\r\nhost: a\r\ncontent-length: %d\r\n\r\n%s", len(body), body)
			wants = append(wants, want{200, body})
		case 5:
			body := big(id, r.Intn(3000))
			fmt.Fprintf(&script, "POST /echo HTTP/1.1\r\nhost: a\r\ntransfer-encoding: chunked\r\n\r\n")
			for at := 0; at < len(body); {
				n := min(1+r.Intn(700), len(body)-at)
				fmt.Fprintf(&script, "%x\r\n%s\r\n", n, body[at:at+n])
				at += n
			}
			script.WriteString("0\r\n\r\n")
			wants = append(wants, want{200, body})
		}
	}
	breaks, half := r.Intn(8) == 0, r.Intn(4) == 0
	pieces := rand.New(rand.NewSource(r.Int63()))
	go func() {
		b, r := script.Bytes(), pieces
		if breaks { b = b[:r.Intn(len(b))] }
		for len(b) > 0 {
			n := len(b)
			if r.Intn(2) == 0 { n = 1 + r.Intn(len(b)) }
			if r.Intn(10) == 0 { n = 1 }
			if _, err := c.Write(b[:n]); err != nil { return }
			b = b[n:]
			if r.Intn(3) == 0 { time.Sleep(time.Duration(r.Intn(3000)) * time.Microsecond) }
		}
		if breaks { x.gone.Add(1); raw.(*net.TCPConn).SetLinger(0); raw.Close(); return }
		if half { c.(interface{ CloseWrite() error }).CloseWrite(); if c != raw && r.Intn(2) == 0 { raw.(*net.TCPConn).CloseWrite() } }
	}()
	in := bufio.NewReaderSize(c, 16+r.Intn(20000))
	for i, w := range wants {
		res, err := http.ReadResponse(in, nil)
		if err != nil { if !breaks { x.bad("answer %d of %d: %v", i, len(wants), err) }; return }
		body, err := io.ReadAll(res.Body)
		if err != nil { if !breaks { x.bad("body of answer %d of %d: %v", i, len(wants), err) }; return }
		if res.StatusCode != w.status || !bytes.Equal(body, w.body) { x.bad("answer %d is %d with %d bytes, not %d with %d", i, res.StatusCode, len(body), w.status, len(w.body)); return }
		x.answers.Add(1)
		if r.Intn(20) == 0 { time.Sleep(time.Duration(r.Intn(20)) * time.Millisecond) }
	}
	if half { if n, err := in.Read(make([]byte, 1)); n != 0 || err != io.EOF { x.bad("after the last answer: %d %v", n, err) } }
}

func crowd(address string, many, seconds, most int, secure bool) bool {
	x := &crowded{tickets: tls.NewLRUClientSessionCache(256), tls: secure}
	end := time.Now().Add(time.Duration(seconds) * time.Second)
	var all sync.WaitGroup
	var conns atomic.Int64
	for i := 0; i < many; i++ {
		all.Add(1)
		go func(seed int64) {
			defer all.Done()
			r := rand.New(rand.NewSource(seed))
			for time.Now().Before(end) && conns.Add(1) <= int64(most) { x.one(address, r) }
		}(int64(i))
	}
	all.Wait()
	says(map[bool]string{true: "a crowd with TLS", false: "a crowd without TLS"}[secure], x.wrong.Load() == 0 && x.answers.Load() > 0,
		"%d connections, %d answers are right and %d wrong, %d clients were gone all of a sudden, %d came with a ticket", min(conns.Load(), int64(most)), x.answers.Load(), x.wrong.Load(), x.gone.Load(), x.again.Load())
	return x.wrong.Load() == 0
}
