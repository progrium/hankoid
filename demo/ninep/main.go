// Command ninep is a tiny 9P2000 server and client for the builtin-gateway demo (demo/README.md).
//
//	ninep serve [-addr 127.0.0.1:5640]
//	ninep cat [-helper hankoid] [-uname NAME] URL FILE
//	ninep hold [-helper hankoid] [-uname NAME] URL
//
// The server serves one directory holding one file, whoami, which reads back the uname and aname
// the connection attached with. Behind the gateway, that's the identity the gateway put there,
// whatever the client sent.
//
// The client speaks 9P over WebSocket, the way h9 does. It gets its Authorization header from a
// credential helper ("hankoid cred get URL"), attaches with -uname (to show the gateway replaces
// it), and prints the 101 response's 9P-User header on stderr. cat reads a file and prints it;
// hold stays attached until the gateway hangs up, then prints the close code.
//
// It knows only the messages it needs: version, attach, walk, open, read, clunk, and stat.
package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const (
	tTversion = 100
	tTattach  = 104
	tRerror   = 107
	tTflush   = 108
	tTwalk    = 110
	tTopen    = 112
	tTread    = 116
	tTclunk   = 120
	tTstat    = 124

	noFid   = ^uint32(0)
	noTag   = ^uint16(0)
	version = "9P2000"
	msize   = 8192
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("ninep: ")
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	switch cmd {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		addr := fs.String("addr", "127.0.0.1:5640", "TCP address to listen on")
		fs.Parse(args)
		serve(*addr)
	case "cat", "hold":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		helper := fs.String("helper", "hankoid", "hankoid binary, run as `HELPER cred get URL`")
		uname := fs.String("uname", "mallory", "uname to claim in Tattach (the gateway replaces it)")
		fs.Parse(args)
		want := 2
		if cmd == "hold" {
			want = 1
		}
		if fs.NArg() != want {
			usage()
		}
		c, err := dial(fs.Arg(0), *helper)
		if err != nil {
			log.Fatal(err)
		}
		if err := c.attach(*uname); err != nil {
			log.Fatal(err)
		}
		if cmd == "cat" {
			b, err := c.read(fs.Arg(1))
			if err != nil {
				log.Fatal(err)
			}
			os.Stdout.Write(b)
			c.ws.Close(websocket.StatusNormalClosure, "")
			return
		}
		fmt.Fprintln(os.Stderr, "ninep: attached; waiting for the gateway to hang up")
		code, reason := c.hold()
		fmt.Printf("closed: %d %s\n", code, reason)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: ninep serve [-addr ADDR] | ninep cat [-helper H] [-uname U] URL FILE | ninep hold [-helper H] [-uname U] URL")
	os.Exit(2)
}

// --- encoding

type enc struct{ b []byte }

func newMsg(typ byte, tag uint16) *enc {
	e := &enc{b: make([]byte, 4, 64)}
	e.u8(typ)
	e.u16(tag)
	return e
}
func (e *enc) u8(v byte)    { e.b = append(e.b, v) }
func (e *enc) u16(v uint16) { e.b = binary.LittleEndian.AppendUint16(e.b, v) }
func (e *enc) u32(v uint32) { e.b = binary.LittleEndian.AppendUint32(e.b, v) }
func (e *enc) u64(v uint64) { e.b = binary.LittleEndian.AppendUint64(e.b, v) }
func (e *enc) str(s string) { e.u16(uint16(len(s))); e.b = append(e.b, s...) }
func (e *enc) qid(q qid)    { e.u8(q.typ); e.u32(0); e.u64(q.path) }
func (e *enc) bytes() []byte {
	binary.LittleEndian.PutUint32(e.b, uint32(len(e.b)))
	return e.b
}

type dec struct {
	b   []byte
	err error
}

func (d *dec) take(n int) []byte {
	if d.err != nil || len(d.b) < n {
		d.err = errors.New("short 9P message")
		return make([]byte, n)
	}
	v := d.b[:n]
	d.b = d.b[n:]
	return v
}
func (d *dec) u8() byte     { return d.take(1)[0] }
func (d *dec) u16() uint16  { return binary.LittleEndian.Uint16(d.take(2)) }
func (d *dec) u32() uint32  { return binary.LittleEndian.Uint32(d.take(4)) }
func (d *dec) u64() uint64  { return binary.LittleEndian.Uint64(d.take(8)) }
func (d *dec) str() string  { return string(d.take(int(d.u16()))) }
func (d *dec) qid() qid     { t := d.u8(); d.u32(); return qid{t, d.u64()} }
func body(m []byte) *dec    { return &dec{b: m[7:]} }
func tagOf(m []byte) uint16 { return binary.LittleEndian.Uint16(m[5:]) }

type qid struct {
	typ  byte
	path uint64
}

var (
	rootQid   = qid{0x80, 0}
	whoamiQid = qid{0, 1}
)

// --- server

func serve(addr string) {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("serving 9P2000 on %s", addr)
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serveConn(c)
	}
}

type fid struct {
	file   string // "" for the root directory, or "whoami"
	uname  string
	aname  string
	opened bool
}

func serveConn(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	fids := map[uint32]*fid{}
	for {
		var hdr [4]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return
		}
		n := binary.LittleEndian.Uint32(hdr[:])
		if n < 7 || n > msize {
			return
		}
		m := make([]byte, n)
		copy(m, hdr[:])
		if _, err := io.ReadFull(r, m[4:]); err != nil {
			return
		}
		if _, err := c.Write(handle(m, fids)); err != nil {
			return
		}
	}
}

func rerror(tag uint16, msg string) []byte {
	e := newMsg(tRerror, tag)
	e.str(msg)
	return e.bytes()
}

func handle(m []byte, fids map[uint32]*fid) []byte {
	typ, tag, d := m[4], tagOf(m), body(m)
	switch typ {
	case tTversion:
		size, v := d.u32(), d.str()
		e := newMsg(tTversion+1, tag)
		e.u32(min(size, msize))
		if v == version || strings.HasPrefix(v, version+".") {
			e.str(version)
		} else {
			e.str("unknown")
		}
		return e.bytes()
	case tTattach:
		f, _ := d.u32(), d.u32()
		uname, aname := d.str(), d.str()
		log.Printf("attach: uname=%q aname=%q", uname, aname)
		fids[f] = &fid{uname: uname, aname: aname}
		e := newMsg(tTattach+1, tag)
		e.qid(rootQid)
		return e.bytes()
	case tTflush:
		return newMsg(tTflush+1, tag).bytes()
	case tTwalk:
		f, nf, n := d.u32(), d.u32(), d.u16()
		src := fids[f]
		if src == nil {
			return rerror(tag, "unknown fid")
		}
		dst := *src
		dst.opened = false
		var qids []qid
	walk:
		for range n {
			switch name := d.str(); {
			case dst.file == "" && name == "whoami":
				dst.file = name
				qids = append(qids, whoamiQid)
			case name == "..":
				dst.file = ""
				qids = append(qids, rootQid)
			default:
				break walk
			}
		}
		if len(qids) == 0 && n > 0 {
			return rerror(tag, "file not found")
		}
		if len(qids) == int(n) {
			fids[nf] = &dst
		}
		e := newMsg(tTwalk+1, tag)
		e.u16(uint16(len(qids)))
		for _, q := range qids {
			e.qid(q)
		}
		return e.bytes()
	case tTopen:
		f := fids[d.u32()]
		if f == nil {
			return rerror(tag, "unknown fid")
		}
		if mode := d.u8(); mode&3 != 0 {
			return rerror(tag, "permission denied")
		}
		f.opened = true
		e := newMsg(tTopen+1, tag)
		e.qid(f.qid())
		e.u32(0)
		return e.bytes()
	case tTread:
		f := fids[d.u32()]
		off, count := d.u64(), d.u32()
		if f == nil || !f.opened {
			return rerror(tag, "fid not open")
		}
		var data []byte
		if f.file == "" {
			data = stat(whoamiQid, "whoami", uint64(len(f.content())))
		} else {
			data = []byte(f.content())
		}
		data = data[min(off, uint64(len(data))):]
		data = data[:min(uint32(len(data)), count)]
		e := newMsg(tTread+1, tag)
		e.u32(uint32(len(data)))
		e.b = append(e.b, data...)
		return e.bytes()
	case tTclunk:
		delete(fids, d.u32())
		return newMsg(tTclunk+1, tag).bytes()
	case tTstat:
		f := fids[d.u32()]
		if f == nil {
			return rerror(tag, "unknown fid")
		}
		st := stat(rootQid, "/", 0)
		if f.file != "" {
			st = stat(whoamiQid, "whoami", uint64(len(f.content())))
		}
		e := newMsg(tTstat+1, tag)
		e.u16(uint16(len(st)))
		e.b = append(e.b, st...)
		return e.bytes()
	}
	return rerror(tag, "not supported by ninep")
}

func (f *fid) qid() qid {
	if f.file == "" {
		return rootQid
	}
	return whoamiQid
}

func (f *fid) content() string {
	return fmt.Sprintf("uname=%s aname=%s\n", f.uname, f.aname)
}

// stat encodes a 9P2000 stat entry.
func stat(q qid, name string, length uint64) []byte {
	e := &enc{b: make([]byte, 2)}
	e.u16(0) // type
	e.u32(0) // dev
	e.qid(q) //
	mode := uint32(0o444)
	if q.typ&0x80 != 0 {
		mode = 0x80000000 | 0o555
	}
	e.u32(mode)
	e.u32(uint32(time.Now().Unix()))
	e.u32(uint32(time.Now().Unix()))
	e.u64(length)
	e.str(name)
	e.str("ninep")
	e.str("ninep")
	e.str("ninep")
	binary.LittleEndian.PutUint16(e.b, uint16(len(e.b)-2))
	return e.b
}

// --- client

type client struct {
	ws  *websocket.Conn
	tag uint16
}

// dial connects to URL with the Authorization header the credential helper prints.
func dial(url, helper string) (*client, error) {
	out, err := exec.Command(helper, "cred", "get", url).Output()
	if err != nil {
		return nil, fmt.Errorf("%s cred get %s: %w", helper, url, err)
	}
	name, value, ok := strings.Cut(strings.TrimSpace(string(out)), ": ")
	if !ok {
		return nil, fmt.Errorf("%s cred get: unexpected output", helper)
	}
	h := http.Header{}
	h.Set(name, value)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, res, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: h, Subprotocols: []string{"9p"}})
	if err != nil {
		if res != nil {
			return nil, fmt.Errorf("handshake: %s (WWW-Authenticate: %s)", res.Status, res.Header.Get("WWW-Authenticate"))
		}
		return nil, err
	}
	ws.SetReadLimit(msize)
	fmt.Fprintf(os.Stderr, "ninep: connected; the gateway says 9P-User: %s\n", res.Header.Get("9P-User"))
	return &client{ws: ws}, nil
}

func (c *client) rpc(e *enc) (*dec, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	m := e.bytes()
	if err := c.ws.Write(ctx, websocket.MessageBinary, m); err != nil {
		return nil, err
	}
	_, r, err := c.ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	if len(r) < 7 {
		return nil, errors.New("short reply")
	}
	if r[4] == tRerror {
		return nil, errors.New(body(r).str())
	}
	if r[4] != m[4]+1 {
		return nil, fmt.Errorf("unexpected reply type %d", r[4])
	}
	return body(r), nil
}

func (c *client) next(typ byte) *enc {
	c.tag++
	return newMsg(typ, c.tag)
}

func (c *client) attach(uname string) error {
	e := newMsg(tTversion, noTag)
	e.u32(msize)
	e.str(version)
	d, err := c.rpc(e)
	if err != nil {
		return fmt.Errorf("version: %w", err)
	}
	if d.u32(); d.str() != version {
		return errors.New("version: refused")
	}
	e = c.next(tTattach)
	e.u32(0)
	e.u32(noFid)
	e.str(uname)
	e.str("")
	if _, err := c.rpc(e); err != nil {
		return fmt.Errorf("attach: %w", err)
	}
	return nil
}

func (c *client) read(name string) ([]byte, error) {
	e := c.next(tTwalk)
	e.u32(0)
	e.u32(1)
	e.u16(1)
	e.str(name)
	d, err := c.rpc(e)
	if err != nil {
		return nil, fmt.Errorf("walk: %w", err)
	}
	if d.u16() != 1 {
		return nil, fmt.Errorf("walk: %s not found", name)
	}
	e = c.next(tTopen)
	e.u32(1)
	e.u8(0)
	if _, err := c.rpc(e); err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	e = c.next(tTread)
	e.u32(1)
	e.u64(0)
	e.u32(msize - 11)
	d, err = c.rpc(e)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	data := d.take(int(d.u32()))
	e = c.next(tTclunk)
	e.u32(1)
	c.rpc(e)
	return data, d.err
}

// hold waits for the connection to close and returns its close code and reason.
func (c *client) hold() (websocket.StatusCode, string) {
	for {
		_, _, err := c.ws.Read(context.Background())
		if err != nil {
			var ce websocket.CloseError
			if errors.As(err, &ce) {
				return ce.Code, ce.Reason
			}
			return -1, err.Error()
		}
	}
}
