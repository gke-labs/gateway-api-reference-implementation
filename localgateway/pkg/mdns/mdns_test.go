// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package mdns

import (
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func getOccupiedPort(t *testing.T) (int, net.PacketConn) {
	t.Helper()
	c, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		t.Fatalf("failed to bind test socket: %v", err)
	}
	port := c.LocalAddr().(*net.UDPAddr).Port
	return port, c
}

// inProcessQuerier is an mDNS client for testing on loopback.
type inProcessQuerier struct {
	port int
	conn net.PacketConn
}

func newInProcessQuerier(t *testing.T, port int) *inProcessQuerier {
	t.Helper()
	c, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		t.Fatalf("failed to create in-process querier: %v", err)
	}
	return &inProcessQuerier{port: port, conn: c}
}

func (q *inProcessQuerier) Close() {
	_ = q.conn.Close()
}

func (q *inProcessQuerier) Query(name string, qtype dnsmessage.Type, timeout time.Duration) ([]dnsmessage.Resource, error) {
	return q.QueryWithAnswers(name, qtype, nil, timeout)
}

func (q *inProcessQuerier) QueryWithAnswers(name string, qtype dnsmessage.Type, knownAnswers []dnsmessage.Resource, timeout time.Duration) ([]dnsmessage.Resource, error) {
	qname, err := dnsmessage.NewName(ToFQDN(name))
	if err != nil {
		return nil, err
	}

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
	b.EnableCompression()

	if err := b.StartQuestions(); err != nil {
		return nil, err
	}
	if err := b.Question(dnsmessage.Question{
		Name:  qname,
		Type:  qtype,
		Class: dnsmessage.ClassINET, // legacy query from ephemeral port
	}); err != nil {
		return nil, err
	}

	if len(knownAnswers) > 0 {
		if err := b.StartAnswers(); err != nil {
			return nil, err
		}
		for _, ans := range knownAnswers {
			if err := appendResource(&b, ans); err != nil {
				return nil, err
			}
		}
	}

	data, err := b.Finish()
	if err != nil {
		return nil, err
	}

	dst := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: q.port}
	if _, err := q.conn.WriteTo(data, dst); err != nil {
		return nil, err
	}

	_ = q.conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 4096)
	n, _, err := q.conn.ReadFrom(buf)
	if err != nil {
		return nil, err
	}

	var p dnsmessage.Parser
	if _, err := p.Start(buf[:n]); err != nil {
		return nil, err
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, err
	}
	var answers []dnsmessage.Resource
	for {
		ans, err := p.Answer()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return nil, err
		}
		answers = append(answers, ans)
	}
	return answers, nil
}

// TestPortAlreadyTakenFailsStartup occupies a random ephemeral port first and verifies that
// starting a responder on that port fails clearly without ever binding port 5353.
func TestPortAlreadyTakenFailsStartup(t *testing.T) {
	port, blocker := getOccupiedPort(t)
	defer blocker.Close()

	_, err := NewResponder(ResponderOptions{Port: port})
	if err == nil {
		t.Fatalf("expected NewResponder to fail on occupied port %d, but succeeded", port)
	}

	expectedSub := "is already in use (host avahi-daemon must be stopped or bound elsewhere)"
	if !strings.Contains(err.Error(), expectedSub) {
		t.Fatalf("expected error containing %q, got: %v", expectedSub, err)
	}
}

// TestMDNSRateLimitAndKnownAnswerSuppression tests multicast response rate limiting (RFC 6762 §6.2)
// and known-answer suppression (§7.1).
func TestMDNSRateLimitAndKnownAnswerSuppression(t *testing.T) {
	resp, err := NewResponder(ResponderOptions{
		Ephemeral:   true,
		DisableIPv6: true,
	})
	if err != nil {
		t.Fatalf("NewResponder failed: %v", err)
	}
	defer resp.Close()

	resp.SetRecord(&RecordSet{
		FQDN: "grafana.local.",
		A:    []net.IP{net.ParseIP("192.168.1.100").To4()},
		TTL:  120,
	})

	var tapMu sync.Mutex
	var tappedMsgs [][]byte
	resp.multicastTap = func(raw []byte) {
		tapMu.Lock()
		defer tapMu.Unlock()
		tappedMsgs = append(tappedMsgs, raw)
	}

	// 1. Simulate standard multicast query (QU bit not set, port=responder.port)
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
	b.EnableCompression()
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("grafana.local."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	qData, err := b.Finish()
	if err != nil {
		t.Fatalf("building query: %v", err)
	}
	from := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: resp.Port()}

	resp.handlePacket(qData, from, false)

	tapMu.Lock()
	count1 := len(tappedMsgs)
	tapMu.Unlock()
	if count1 != 1 {
		t.Fatalf("expected 1 multicast response, got %d", count1)
	}

	// 2. Immediate second query within 1s MUST be suppressed per RFC 6762 §6.2
	resp.handlePacket(qData, from, false)

	tapMu.Lock()
	count2 := len(tappedMsgs)
	tapMu.Unlock()
	if count2 != 1 {
		t.Fatalf("RFC 6762 §6.2 violation: second response within 1s was not rate-limited (got %d)", count2)
	}

	// 3. Known-answer suppression (RFC 6762 §7.1): query containing answer with fresh TTL (100s >= 60s)
	bKnown := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
	bKnown.EnableCompression()
	_ = bKnown.StartQuestions()
	_ = bKnown.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("grafana.local."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	})
	_ = bKnown.StartAnswers()
	_ = bKnown.AResource(
		dnsmessage.ResourceHeader{
			Name:  dnsmessage.MustNewName("grafana.local."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
			TTL:   100, // >= 120/2
		},
		dnsmessage.AResource{A: [4]byte{192, 168, 1, 100}},
	)
	qKnownData, err := bKnown.Finish()
	if err != nil {
		t.Fatalf("building query with known answer: %v", err)
	}

	// Reset rate-limit timer by advancing
	resp.mu.Lock()
	delete(resp.lastMulticast, "grafana.local./1")
	resp.mu.Unlock()

	resp.handlePacket(qKnownData, from, false)

	tapMu.Lock()
	count3 := len(tappedMsgs)
	tapMu.Unlock()
	if count3 != 1 {
		t.Fatalf("RFC 6762 §7.1 violation: known answer with fresh TTL was not suppressed (got %d responses)", count3)
	}
}

// TestMDNSMulticastAndLegacyUnicastResponse verifies that multicast responses set ID 0
// and omit questions, while legacy unicast responses echo the query ID and question.
func TestMDNSMulticastAndLegacyUnicastResponse(t *testing.T) {
	resp, err := NewResponder(ResponderOptions{
		Ephemeral:   true,
		DisableIPv6: true,
	})
	if err != nil {
		t.Fatalf("NewResponder failed: %v", err)
	}
	t.Cleanup(func() {
		if err := resp.Close(); err != nil {
			t.Errorf("resp.Close failed: %v", err)
		}
	})

	resp.SetRecord(&RecordSet{
		FQDN: "grafana.local.",
		A:    []net.IP{net.ParseIP("192.168.1.100").To4()},
		TTL:  120,
	})

	const queryID = 0x4321
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: queryID})
	b.EnableCompression()
	if err := b.StartQuestions(); err != nil {
		t.Fatalf("starting questions: %v", err)
	}
	if err := b.Question(dnsmessage.Question{
		Name:  dnsmessage.MustNewName("grafana.local."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}); err != nil {
		t.Fatalf("adding question: %v", err)
	}
	qData, err := b.Finish()
	if err != nil {
		t.Fatalf("building query: %v", err)
	}

	t.Run("Multicast", func(t *testing.T) {
		var multicastData []byte
		resp.multicastTap = func(raw []byte) { multicastData = raw }
		resp.handlePacket(qData, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: resp.Port()}, false)

		if len(multicastData) == 0 {
			t.Fatalf("expected multicast response, got none")
		}
		var p dnsmessage.Parser
		hdr, err := p.Start(multicastData)
		if err != nil {
			t.Fatalf("parsing response: %v", err)
		}
		if hdr.ID != 0 {
			t.Errorf("multicast response ID must be 0, got %d", hdr.ID)
		}
		if _, err := p.Question(); err != dnsmessage.ErrSectionDone {
			t.Errorf("multicast response must omit questions, got err %v", err)
		}
	})

	t.Run("LegacyUnicast", func(t *testing.T) {
		legacyConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to create legacy listener: %v", err)
		}
		t.Cleanup(func() {
			if err := legacyConn.Close(); err != nil {
				t.Errorf("legacyConn.Close failed: %v", err)
			}
		})

		resp.handlePacket(qData, legacyConn.LocalAddr(), false)

		buf := make([]byte, 1024)
		if err := legacyConn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatalf("setting read deadline: %v", err)
		}
		n, _, err := legacyConn.ReadFrom(buf)
		if err != nil {
			t.Fatalf("reading legacy unicast response: %v", err)
		}

		var p dnsmessage.Parser
		hdr, err := p.Start(buf[:n])
		if err != nil {
			t.Fatalf("parsing response: %v", err)
		}
		if hdr.ID != queryID {
			t.Errorf("legacy unicast response ID must match query ID %d, got %d", queryID, hdr.ID)
		}
		q, err := p.Question()
		if err != nil {
			t.Fatalf("reading question: %v", err)
		}
		if q.Name.String() != "grafana.local." || q.Type != dnsmessage.TypeA {
			t.Errorf("expected echoed question grafana.local. TypeA, got %v", q)
		}
	})
}

// TestMDNSKnownAnswerNameMatching verifies that known-answer suppression compares record names case-insensitively.
func TestMDNSKnownAnswerNameMatching(t *testing.T) {
	setup := func(t *testing.T) (*Responder, net.Addr, func() int) {
		resp, err := NewResponder(ResponderOptions{Ephemeral: true, DisableIPv6: true})
		if err != nil {
			t.Fatalf("NewResponder: %v", err)
		}
		t.Cleanup(func() {
			if err := resp.Close(); err != nil {
				t.Errorf("resp.Close: %v", err)
			}
		})
		resp.SetRecord(&RecordSet{FQDN: "grafana.local.", A: []net.IP{net.IPv4(192, 168, 1, 100)}, TTL: 120})

		var (
			tapMu sync.Mutex
			count int
		)
		resp.multicastTap = func([]byte) {
			tapMu.Lock()
			count++
			tapMu.Unlock()
		}
		return resp, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: resp.Port()}, func() int {
			tapMu.Lock()
			defer tapMu.Unlock()
			return count
		}
	}

	buildQueryWithKnownAnswer := func(t *testing.T, kaName string) []byte {
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
		b.EnableCompression()
		if err := b.StartQuestions(); err != nil {
			t.Fatalf("StartQuestions: %v", err)
		}
		if err := b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("grafana.local."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}); err != nil {
			t.Fatalf("Question: %v", err)
		}
		if err := b.StartAnswers(); err != nil {
			t.Fatalf("StartAnswers: %v", err)
		}
		hdr := dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(kaName), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 100}
		if err := b.AResource(hdr, dnsmessage.AResource{A: [4]byte{192, 168, 1, 100}}); err != nil {
			t.Fatalf("AResource: %v", err)
		}
		data, err := b.Finish()
		if err != nil {
			t.Fatalf("Finish: %v", err)
		}
		return data
	}

	t.Run("different name does not suppress", func(t *testing.T) {
		resp, from, count := setup(t)
		resp.handlePacket(buildQueryWithKnownAnswer(t, "other.local."), from, false)
		if n := count(); n != 1 {
			t.Fatalf("expected 1 response (known answer with different name should not suppress), got %d", n)
		}
	})

	t.Run("matching name in different case suppresses", func(t *testing.T) {
		resp, from, count := setup(t)
		resp.handlePacket(buildQueryWithKnownAnswer(t, "GRAFANA.LOCAL."), from, false)
		if n := count(); n != 0 {
			t.Fatalf("expected 0 responses (known answer matching in different case must suppress), got %d", n)
		}
	})
}

type captureConn struct {
	*net.UDPConn
	writes [][]byte
}

func (c *captureConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.writes = append(c.writes, append([]byte(nil), p...))
	return len(p), nil
}

func newTestResponder(t *testing.T) (*Responder, *captureConn) {
	t.Helper()

	rawConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	conn := &captureConn{UDPConn: rawConn}

	resp, err := NewResponder(ResponderOptions{
		Port:        rawConn.LocalAddr().(*net.UDPAddr).Port,
		IPv4Conn:    conn,
		DisableIPv6: true,
	})
	if err != nil {
		t.Fatalf("NewResponder failed: %v", err)
	}
	t.Cleanup(func() {
		if err := resp.Close(); err != nil {
			t.Errorf("resp.Close failed: %v", err)
		}
	})

	resp.SetRecord(&RecordSet{
		FQDN: "grafana.local.",
		A:    []net.IP{net.ParseIP("192.168.1.1").To4()},
		TTL:  120,
	})

	return resp, conn
}

// TestMDNSQueryClassFiltering verifies that handlePacket answers IN and ANY questions
// (including with the QU bit set) and ignores other classes like CHAOS per RFC 6762 §5.5.
func TestMDNSQueryClassFiltering(t *testing.T) {
	tests := []struct {
		name       string
		class      dnsmessage.Class
		wantAnswer bool
	}{
		{"CHAOS", dnsmessage.ClassCHAOS, false},
		{"CHAOS with QU", dnsmessage.Class(uint16(dnsmessage.ClassCHAOS) | QUBit), false},
		{"IN", dnsmessage.ClassINET, true},
		{"IN with QU", dnsmessage.Class(uint16(dnsmessage.ClassINET) | QUBit), true},
		{"ANY", dnsmessage.ClassANY, true},
		{"ANY with QU", dnsmessage.Class(uint16(dnsmessage.ClassANY) | QUBit), true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp, conn := newTestResponder(t)
			from := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: resp.Port()}

			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{})
			if err := b.StartQuestions(); err != nil {
				t.Fatalf("StartQuestions: %v", err)
			}
			if err := b.Question(dnsmessage.Question{
				Name:  dnsmessage.MustNewName("grafana.local."),
				Type:  dnsmessage.TypeA,
				Class: tc.class,
			}); err != nil {
				t.Fatalf("Question: %v", err)
			}
			qData, err := b.Finish()
			if err != nil {
				t.Fatalf("Finish: %v", err)
			}

			resp.handlePacket(qData, from, false)

			if tc.wantAnswer && len(conn.writes) == 0 {
				t.Fatalf("expected answer for class %v, got none", tc.class)
			}
			if !tc.wantAnswer && len(conn.writes) > 0 {
				t.Fatalf("expected no answer for class %v, got %d", tc.class, len(conn.writes))
			}
		})
	}
}
