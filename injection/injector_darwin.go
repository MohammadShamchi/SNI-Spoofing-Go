//go:build darwin

package injection

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"sni-spoofing-go/connection"
	"sni-spoofing-go/packet"
)

const darwinDivertRecvBufMax = 65536

type FakeTcpInjector struct {
	fd          int
	recvBuf     []byte
	Connections sync.Map
	byLocalPort sync.Map // uint16 -> *FakeInjectiveConnection

	connectIP   string
	connectPort uint16
	nicMTU      int
	divertPort  uint16
	pfAnchor    string
	pfToken     string

	ctx             context.Context
	cancel          context.CancelFunc
	injectorReady   chan struct{}
	injectorOpenErr error

	shutdown  atomic.Bool
	closeOnce sync.Once
	sendMu    sync.Mutex
}

func NewFakeTcpInjector(interfaceIP string, connectIPv4s []string, connectPort uint16) (*FakeTcpInjector, error) {
	if len(connectIPv4s) == 0 {
		return nil, fmt.Errorf("no upstream IPv4 addresses")
	}
	connectIP := connectIPv4s[0]

	ctx, cancel := context.WithCancel(context.Background())
	port, err := randomDivertPort()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("divert port: %w", err)
	}

	mtu := nicMTUForLocalIPv4(interfaceIP)
	if mtu == 0 {
		log.Printf("injector: fallback MSS %d", fallbackTCPPayloadMax)
	}

	f := &FakeTcpInjector{
		fd:            -1,
		recvBuf:       make([]byte, darwinDivertRecvBufMax),
		connectIP:     connectIP,
		connectPort:   connectPort,
		nicMTU:        mtu,
		divertPort:    port,
		pfAnchor:      fmt.Sprintf("com.apple/sni-spoofing-go-%d", port),
		ctx:           ctx,
		cancel:        cancel,
		injectorReady: make(chan struct{}),
	}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_DIVERT)
	if err != nil {
		cancel()
		return nil, explainDarwinDivertError(err)
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Port: int(port)}); err != nil {
		unix.Close(fd)
		cancel()
		return nil, fmt.Errorf("bind divert socket: %w", err)
	}
	f.fd = fd

	if err := f.setupPF(); err != nil {
		unix.Close(fd)
		cancel()
		return nil, fmt.Errorf("failed to setup pf: %w", err)
	}

	return f, nil
}

func randomDivertPort() (uint16, error) {
	var b [2]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return 0, err
		}
		v := binary.BigEndian.Uint16(b[:])
		if v >= 1024 {
			return v, nil
		}
	}
}

func explainDarwinDivertError(err error) error {
	return fmt.Errorf("create divert socket: %w; macOS support requires root and PF divert sockets", err)
}

func (f *FakeTcpInjector) setupPF() error {
	rules := fmt.Sprintf(`pass out quick inet proto tcp from any to %s port %d divert-packet port %d no state
pass in quick inet proto tcp from %s port %d to any divert-packet port %d no state
`, f.connectIP, f.connectPort, f.divertPort, f.connectIP, f.connectPort, f.divertPort)

	if err := runPFCommand([]string{"pfctl", "-a", f.pfAnchor, "-f", "-"}, strings.NewReader(rules)); err != nil {
		return fmt.Errorf("pf anchor rules: %w", err)
	}
	token, err := enablePF()
	if err != nil {
		_ = runPFCommand([]string{"pfctl", "-a", f.pfAnchor, "-F", "rules"}, nil)
		return err
	}
	f.pfToken = token

	log.Printf("pf: ready anchor=%s divert=%d", f.pfAnchor, f.divertPort)
	return nil
}

func enablePF() (string, error) {
	var out bytes.Buffer
	cmd := exec.Command("pfctl", "-E")
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("pf enable: %s: %w", strings.TrimSpace(out.String()), err)
	}
	return parsePFToken(out.String()), nil
}

func parsePFToken(output string) string {
	for _, field := range strings.Fields(output) {
		if _, err := strconv.ParseUint(field, 10, 64); err == nil {
			return field
		}
	}
	return ""
}

func runPFCommand(argv []string, stdin io.Reader) error {
	if len(argv) == 0 {
		return fmt.Errorf("empty command")
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %v: %s: %w", argv[0], argv[1:], string(output), err)
	}
	return nil
}

func (f *FakeTcpInjector) cleanupPF() {
	_ = runPFCommand([]string{"pfctl", "-a", f.pfAnchor, "-F", "rules"}, nil)
	if f.pfToken != "" {
		_ = runPFCommand([]string{"pfctl", "-X", f.pfToken}, nil)
	}
}

func (f *FakeTcpInjector) Start() error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	close(f.injectorReady)
	for {
		n, from, err := unix.Recvfrom(f.fd, f.recvBuf, 0)
		if err != nil {
			if f.shutdown.Load() || f.ctx.Err() != nil {
				return nil
			}
			log.Printf("divert recv error: %v", err)
			continue
		}
		if n == 0 {
			continue
		}
		addr := cloneSockaddr(from)
		if addr == nil {
			continue
		}
		f.inject(f.recvBuf[:n], addr)
	}
}

func (f *FakeTcpInjector) WaitInjectorReady() error {
	<-f.injectorReady
	return f.injectorOpenErr
}

func (f *FakeTcpInjector) Close() {
	f.shutdown.Store(true)
	f.closeOnce.Do(func() {
		f.cancel()
		if f.fd >= 0 {
			_ = unix.Close(f.fd)
			f.fd = -1
		}
		f.cleanupPF()
	})
}

func cloneSockaddr(addr unix.Sockaddr) unix.Sockaddr {
	switch a := addr.(type) {
	case *unix.SockaddrInet4:
		cp := *a
		return &cp
	default:
		return nil
	}
}

func (f *FakeTcpInjector) sendPacket(raw []byte, addr unix.Sockaddr) error {
	if f.shutdown.Load() {
		return nil
	}
	f.sendMu.Lock()
	err := unix.Sendto(f.fd, raw, 0, addr)
	f.sendMu.Unlock()
	if err != nil && !f.shutdown.Load() {
		log.Printf("divert send error: %v", err)
	}
	return err
}

func (f *FakeTcpInjector) runFakeInjection(rawCopy []byte, addr unix.Sockaddr, conn *FakeInjectiveConnection) {
	defer conn.FakeInjectInProgress.Store(false)

	time.Sleep(1 * time.Millisecond)

	if !conn.IsMonitoring() {
		return
	}
	if conn.BypassMethod != "wrong_seq" {
		log.Printf("not implemented bypass method: %s", conn.BypassMethod)
		conn.Mu.Lock()
		conn.AbortUnexpectedCloseLocked()
		conn.Mu.Unlock()
		return
	}

	repeat := conn.FakeRepeat
	if repeat < 1 {
		repeat = 1
	}
	total := len(conn.FakeData)
	mss := segmentMSS(f.nicMTU, rawCopy)
	segPerInject := (total + mss - 1) / mss
	if segPerInject < 1 {
		segPerInject = 1
	}

	for i := 0; i < repeat; i++ {
		if !conn.IsMonitoring() {
			return
		}
		if err := injectWrongSeqClientHello(f.nicMTU, rawCopy, conn, conn.IsMonitoring, func(pkt []byte) error {
			return f.sendPacket(pkt, addr)
		}); err != nil {
			if err == errInjectionCanceled {
				return
			}
			log.Printf("inject fake ClientHello: %v", err)
			conn.Mu.Lock()
			conn.AbortUnexpectedCloseLocked()
			conn.Mu.Unlock()
			return
		}
		log.Printf("injector: fake ClientHello sent (%d/%d, %d bytes, %d segment(s))",
			i+1, repeat, total, segPerInject)
		if i+1 < repeat && conn.FakeDelay > 0 && !sleepWhileContinue(conn.FakeDelay, conn.IsMonitoring) {
			return
		}
	}

	conn.FakeSent.Store(true)
	if conn.PostFakeAckObserved.Load() {
		conn.Mu.Lock()
		defer conn.Mu.Unlock()
		if conn.Monitor {
			conn.Monitor = false
			select {
			case conn.T2aChan <- "fake_data_ack_recv":
			default:
			}
		}
	}
}

func (f *FakeTcpInjector) onUnexpectedPacket(raw []byte, addr unix.Sockaddr, conn *FakeInjectiveConnection, info string) {
	log.Printf("injector: %s %s", info, packet.PacketSummary(raw))
	if conn.Sock != nil {
		conn.Sock.Close()
	}
	if conn.PeerSock != nil {
		conn.PeerSock.Close()
	}
	conn.Monitor = false
	select {
	case conn.T2aChan <- "unexpected_close":
	default:
	}
	_ = f.sendPacket(raw, addr)
}

func (f *FakeTcpInjector) onInboundPacket(raw []byte, addr unix.Sockaddr, conn *FakeInjectiveConnection) {
	if conn.SynSeq == -1 {
		f.onUnexpectedPacket(raw, addr, conn, "unexpected inbound packet, no syn sent!")
		return
	}

	flags := packet.GetTCPFlags(raw)
	payloadLen := packet.TCPPayloadLen(raw)
	seqNum := packet.TCPSeqNum(raw)
	ackNum := packet.TCPAckNum(raw)

	if flags.ACK && flags.SYN && !flags.RST && !flags.FIN && payloadLen == 0 {
		if conn.SynAckSeq != -1 && conn.SynAckSeq != int64(seqNum) {
			f.onUnexpectedPacket(raw, addr, conn,
				fmt.Sprintf("unexpected inbound syn-ack, seq change! %d %d", seqNum, conn.SynAckSeq))
			return
		}
		expectedAck := uint32((uint32(conn.SynSeq) + 1) & 0xffffffff)
		if ackNum != expectedAck {
			f.onUnexpectedPacket(raw, addr, conn,
				fmt.Sprintf("unexpected inbound syn-ack, ack not matched! %d %d", ackNum, conn.SynSeq))
			return
		}
		conn.SynAckSeq = int64(seqNum)
		_ = f.sendPacket(raw, addr)
		return
	}

	if flags.ACK && !flags.SYN && !flags.RST && conn.FakeInjectInProgress.Load() && !conn.FakeSent.Load() {
		conn.PostFakeAckObserved.Store(true)
		_ = f.sendPacket(raw, addr)
		return
	}

	if flags.ACK && !flags.SYN && !flags.RST && conn.FakeSent.Load() && conn.SynAckSeq != -1 {
		strict := postFakeInboundStrictOK(seqNum, ackNum, conn)
		permissive := postFakeInboundPermissiveOK(flags)
		if !strict && !permissive {
			f.onUnexpectedPacket(raw, addr, conn,
				fmt.Sprintf("unexpected inbound after fake seq=%d ack=%d synAck=%d syn=%d strict=%v", seqNum, ackNum, conn.SynAckSeq, conn.SynSeq, strict))
			return
		}
		conn.Monitor = false
		_ = f.sendPacket(raw, addr)
		select {
		case conn.T2aChan <- "fake_data_ack_recv":
		default:
		}
		return
	}

	f.onUnexpectedPacket(raw, addr, conn, "unexpected inbound packet")
}

func (f *FakeTcpInjector) onOutboundPacket(raw []byte, addr unix.Sockaddr, conn *FakeInjectiveConnection) {
	if conn.FakeSent.Load() {
		_ = f.sendPacket(raw, addr)
		return
	}
	if conn.FakeInjectInProgress.Load() {
		_ = f.sendPacket(raw, addr)
		return
	}

	flags := packet.GetTCPFlags(raw)
	payloadLen := packet.TCPPayloadLen(raw)
	seqNum := packet.TCPSeqNum(raw)
	ackNum := packet.TCPAckNum(raw)

	if flags.SYN && !flags.ACK && !flags.RST && !flags.FIN && payloadLen == 0 {
		if ackNum != 0 {
			f.onUnexpectedPacket(raw, addr, conn, "unexpected outbound syn, ack_num is not zero!")
			return
		}
		if conn.SynSeq != -1 && conn.SynSeq != int64(seqNum) {
			f.onUnexpectedPacket(raw, addr, conn,
				fmt.Sprintf("unexpected outbound syn, seq not matched! %d %d", seqNum, conn.SynSeq))
			return
		}
		conn.SynSeq = int64(seqNum)
		_ = f.sendPacket(raw, addr)
		return
	}

	if flags.ACK && !flags.SYN && !flags.RST && !flags.FIN && payloadLen == 0 {
		expectedSeq := uint32((uint32(conn.SynSeq) + 1) & 0xffffffff)
		if conn.SynSeq == -1 || expectedSeq != seqNum {
			f.onUnexpectedPacket(raw, addr, conn,
				fmt.Sprintf("unexpected outbound ack, seq not matched! %d %d", seqNum, conn.SynSeq))
			return
		}
		expectedAck := uint32((uint32(conn.SynAckSeq) + 1) & 0xffffffff)
		if conn.SynAckSeq == -1 || ackNum != expectedAck {
			f.onUnexpectedPacket(raw, addr, conn,
				fmt.Sprintf("unexpected outbound ack, ack not matched! %d %d", ackNum, conn.SynAckSeq))
			return
		}
		_ = f.sendPacket(raw, addr)

		rawCopy := make([]byte, len(raw))
		copy(rawCopy, raw)
		addrCopy := cloneSockaddr(addr)
		conn.FakeInjectInProgress.Store(true)
		go f.runFakeInjection(rawCopy, addrCopy, conn)
		return
	}

	f.onUnexpectedPacket(raw, addr, conn, "unexpected outbound packet")
}

func (f *FakeTcpInjector) inject(raw []byte, addr unix.Sockaddr) {
	if len(raw) < 40 {
		_ = f.sendPacket(raw, addr)
		return
	}
	if packet.IPVersion(raw) != 4 {
		_ = f.sendPacket(raw, addr)
		return
	}

	srcIP := packet.IPv4SrcAddr(raw).String()
	dstIP := packet.IPv4DstAddr(raw).String()
	srcPort := packet.TCPSrcPort(raw)
	dstPort := packet.TCPDstPort(raw)

	conn, outbound, ok := f.lookupConnQuad(srcIP, srcPort, dstIP, dstPort)
	if !ok {
		_ = f.sendPacket(raw, addr)
		return
	}

	c := conn
	c.Mu.Lock()
	defer c.Mu.Unlock()
	if !c.Monitor {
		_ = f.sendPacket(raw, addr)
		return
	}
	if outbound {
		f.onOutboundPacket(raw, addr, c)
	} else {
		f.onInboundPacket(raw, addr, c)
	}
}

func (f *FakeTcpInjector) lookupConnQuad(srcIP string, srcPort uint16, dstIP string, dstPort uint16) (conn *FakeInjectiveConnection, outbound bool, ok bool) {
	idOut := connection.ConnID{SrcIP: srcIP, SrcPort: srcPort, DstIP: dstIP, DstPort: dstPort}
	if v, ok := f.Connections.Load(idOut); ok {
		return v.(*FakeInjectiveConnection), true, true
	}
	idIn := connection.ConnID{SrcIP: dstIP, SrcPort: dstPort, DstIP: srcIP, DstPort: srcPort}
	if v, ok := f.Connections.Load(idIn); ok {
		return v.(*FakeInjectiveConnection), false, true
	}
	if v, ok := f.byLocalPort.Load(srcPort); ok {
		c := v.(*FakeInjectiveConnection)
		if ipv4Equal(dstIP, c.DstIP) && dstPort == c.DstPort {
			f.bindObservedTuple(c, srcIP, srcPort)
			return c, true, true
		}
	}
	if v, ok := f.byLocalPort.Load(dstPort); ok {
		c := v.(*FakeInjectiveConnection)
		if ipv4Equal(srcIP, c.DstIP) && srcPort == c.DstPort {
			return c, false, true
		}
	}
	return nil, false, false
}

func (f *FakeTcpInjector) RegisterConn(conn *FakeInjectiveConnection) {
	f.Connections.Store(conn.ID, conn)
	f.byLocalPort.Store(conn.SrcPort, conn)
}

func (f *FakeTcpInjector) UnregisterConn(conn *FakeInjectiveConnection) {
	f.Connections.Delete(conn.ID)
	f.byLocalPort.Delete(conn.SrcPort)
}

func (f *FakeTcpInjector) bindObservedTuple(conn *FakeInjectiveConnection, srcIP string, srcPort uint16) {
	if srcPort == 0 {
		return
	}
	conn.Mu.Lock()
	defer conn.Mu.Unlock()
	if conn.SrcPort == srcPort && ipv4Equal(conn.SrcIP, srcIP) {
		return
	}
	oldID := conn.ID
	oldPort := conn.SrcPort
	conn.SrcIP = srcIP
	conn.SrcPort = srcPort
	conn.ID = connection.ConnID{
		SrcIP:   srcIP,
		SrcPort: srcPort,
		DstIP:   conn.DstIP,
		DstPort: conn.DstPort,
	}
	f.Connections.Delete(oldID)
	f.byLocalPort.Delete(oldPort)
	f.Connections.Store(conn.ID, conn)
	f.byLocalPort.Store(srcPort, conn)
}
