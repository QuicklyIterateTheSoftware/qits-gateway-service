package forward

import (
	"bytes"
	"net"
	"testing"
	"time"
)

func dnsMessage(id uint16, question string) []byte {
	return append([]byte{byte(id >> 8), byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, question...)
}

// A session waits until each of its queries was answered.
func TestDNSWaiting(t *testing.T) {
	var w dnsWaiting
	check := func(what string, want bool) {
		t.Helper()
		if w.any() != want {
			t.Fatalf("%s: waiting %v, want %v", what, !want, want)
		}
	}
	check("nothing asked", false)
	w.answer(dnsMessage(1, "a"))
	check("an answer without a query", false)

	w.query(dnsMessage(1, "a"))
	w.query(dnsMessage(2, "aaaa"))
	w.answer(dnsMessage(2, "aaaa"))
	check("A and AAAA, one answered", true)
	w.answer(dnsMessage(2, "aaaa"))
	check("the same answer again", true)
	w.answer(dnsMessage(1, "a"))
	check("both answered", false)

	w.query(dnsMessage(3, "a"))
	w.query(dnsMessage(3, "a"))
	w.answer(dnsMessage(3, "a"))
	check("a retransmitted query, answered once", false)

	w.query(dnsMessage(0, "a"))
	w.query(dnsMessage(0, "aaaa"))
	w.answer(dnsMessage(0, "a"))
	check("two queries of one id, one answered", true)
	w.answer(dnsMessage(0, "aaaa"))
	check("two queries of one id, both answered", false)

	for i := range dnsMaxWaiting + 1 {
		w.query(dnsMessage(uint16(i), "a"))
	}
	for i := range dnsMaxWaiting + 1 {
		w.answer(dnsMessage(uint16(i), "a"))
	}
	check("more queries than are tracked", true)
	if len(w.list) != 0 {
		t.Fatalf("%d queries kept past the bound", len(w.list))
	}

	w = dnsWaiting{}
	w.query([]byte("q"))
	w.answer([]byte("a"))
	check("no DNS message", true)
}

// datagrams reads whole datagrams of any size, waits, and ends on a close.
func TestDatagrams(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	c, err := net.Dial("udp", server.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	receive := datagrams(c)
	for _, size := range []int{1, 1232, 65507} {
		want := bytes.Repeat([]byte{byte(size)}, size)
		time.AfterFunc(20*time.Millisecond, func() { _, _ = server.WriteTo(want, c.LocalAddr()) })
		buf, n, err := receive()
		if err != nil || !bytes.Equal(buf[:n], want) {
			t.Fatalf("a datagram of %d bytes: got %d, %v", size, n, err)
		}
		datagramBuffers.Put(buf)
	}
	time.AfterFunc(20*time.Millisecond, func() { c.Close() })
	if _, _, err := receive(); err == nil {
		t.Fatal("read from a closed socket")
	}
}
