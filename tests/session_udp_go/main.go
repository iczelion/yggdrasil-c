package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Arceliar/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/core"
)

const (
	udpNextHeader      = 17
	udpSourcePort      = 41231
	udpDestinationPort = 41232
)

const requestPayload = "yggdrasil-c-ipv6-udp-probe"
const responsePrefix = "go-core-udp-echo:"

type udpView struct {
	source      [16]byte
	destination [16]byte
	sourcePort  uint16
	destPort    uint16
	payload     []byte
}

func checksum(data []byte) uint16 {
	var sum uint64
	for len(data) >= 2 {
		sum += uint64(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint64(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func udp6Checksum(source, destination [16]byte, segment []byte) uint16 {
	pseudo := make([]byte, 40+len(segment))
	copy(pseudo[0:16], source[:])
	copy(pseudo[16:32], destination[:])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(segment)))
	pseudo[39] = udpNextHeader
	copy(pseudo[40:], segment)
	return checksum(pseudo)
}

func parseIPv6UDP(packet []byte) (udpView, error) {
	var view udpView
	if len(packet) < 48 || packet[0]>>4 != 6 {
		return view, fmt.Errorf("not a complete IPv6/UDP packet")
	}
	payloadLength := int(binary.BigEndian.Uint16(packet[4:6]))
	if len(packet) != 40+payloadLength || packet[6] != udpNextHeader || packet[7] == 0 {
		return view, fmt.Errorf("invalid IPv6 length, next-header, or hop-limit")
	}
	copy(view.source[:], packet[8:24])
	copy(view.destination[:], packet[24:40])
	segment := packet[40:]
	if len(segment) < 8 || int(binary.BigEndian.Uint16(segment[4:6])) != len(segment) {
		return view, fmt.Errorf("invalid UDP length")
	}
	if udp6Checksum(view.source, view.destination, segment) != 0 {
		return view, fmt.Errorf("invalid IPv6 UDP checksum")
	}
	view.sourcePort = binary.BigEndian.Uint16(segment[0:2])
	view.destPort = binary.BigEndian.Uint16(segment[2:4])
	view.payload = segment[8:]
	return view, nil
}

func buildIPv6UDP(source, destination [16]byte, sourcePort, destPort uint16, payload []byte) ([]byte, error) {
	udpLength := 8 + len(payload)
	if udpLength > 65535 {
		return nil, fmt.Errorf("UDP payload too large")
	}
	packet := make([]byte, 40+udpLength)
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(udpLength))
	packet[6] = udpNextHeader
	packet[7] = 64
	copy(packet[8:24], source[:])
	copy(packet[24:40], destination[:])
	segment := packet[40:]
	binary.BigEndian.PutUint16(segment[0:2], sourcePort)
	binary.BigEndian.PutUint16(segment[2:4], destPort)
	binary.BigEndian.PutUint16(segment[4:6], uint16(udpLength))
	copy(segment[8:], payload)
	checksum := udp6Checksum(source, destination, segment)
	if checksum == 0 {
		checksum = 0xffff
	}
	binary.BigEndian.PutUint16(segment[6:8], checksum)
	return packet, nil
}

func makeCertificate() (*tls.Certificate, ed25519.PublicKey, error) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		return nil, nil, err
	}
	cert := &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  privateKey,
	}
	return cert, publicKey, nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:9002", "TCP listener address")
	password := flag.String("password", "", "Yggdrasil GroupPassword")
	flag.Parse()

	if _, _, err := net.SplitHostPort(*listen); err != nil {
		fmt.Fprintln(os.Stderr, "invalid listen address:", err)
		os.Exit(2)
	}
	cert, publicKey, err := makeCertificate()
	if err != nil {
		fmt.Fprintln(os.Stderr, "create test identity:", err)
		os.Exit(1)
	}
	publicYggAddress := address.AddrForKey(publicKey)
	if publicYggAddress == nil {
		fmt.Fprintln(os.Stderr, "derive Go Yggdrasil address failed")
		os.Exit(1)
	}
	node, err := core.New(cert, nil,
		core.ListenAddress("tcp://"+*listen),
		core.GroupPassword(*password),
		core.NodeInfo(map[string]any{"interop": "yggdrasil-c-session-probe"}),
		core.NodeInfoPrivacy(true),
	)
	if err != nil {
		fmt.Fprintln(os.Stderr, "create Go core:", err)
		os.Exit(1)
	}

	var stopOnce sync.Once
	stop := func() { stopOnce.Do(node.Stop) }
	deadline := time.AfterFunc(60*time.Second, stop)
	defer func() {
		deadline.Stop()
		stop()
	}()

	fmt.Printf("GO_CORE_READY key=%s address=%s listen=%s\n",
		hex.EncodeToString(publicKey), net.IP(publicYggAddress[:]).String(), *listen)
	_ = os.Stdout.Sync()

	ack := make(chan string, 1)
	go func() {
		scanner := bufio.NewScanner(os.Stdin)
		if scanner.Scan() {
			ack <- scanner.Text()
			return
		}
		ack <- ""
	}()

	buffer := make([]byte, 65535)
	for {
		n, from, readErr := node.ReadFrom(buffer)
		if readErr != nil {
			fmt.Fprintln(os.Stderr, "Go Core.ReadFrom:", readErr)
			os.Exit(1)
		}
		if n == 0 {
			continue
		}
		peerAddress, ok := from.(types.Addr)
		if !ok || len(peerAddress) != ed25519.PublicKeySize {
			fmt.Fprintln(os.Stderr, "Go Core.ReadFrom returned unexpected peer address")
			os.Exit(1)
		}
		peerKey := ed25519.PublicKey(append([]byte(nil), peerAddress...))
		peerYggAddress := address.AddrForKey(peerKey)
		if peerYggAddress == nil {
			fmt.Fprintln(os.Stderr, "derive C peer Yggdrasil address failed")
			os.Exit(1)
		}
		packet := append([]byte(nil), buffer[:n]...)
		view, parseErr := parseIPv6UDP(packet)
		if parseErr != nil {
			fmt.Fprintln(os.Stderr, "Go Core.ReadFrom returned unexpected packet:", parseErr)
			os.Exit(1)
		}
		if !bytes.Equal(view.source[:], peerYggAddress[:]) ||
			!bytes.Equal(view.destination[:], publicYggAddress[:]) ||
			view.sourcePort != udpSourcePort || view.destPort != udpDestinationPort ||
			!bytes.Equal(view.payload, []byte(requestPayload)) {
			fmt.Fprintf(os.Stderr, "Go received IPv6/UDP packet with unexpected addresses/ports/payload from %s\n",
				hex.EncodeToString(peerKey))
			os.Exit(1)
		}
		fmt.Printf("GO_CORE_UDP_REQUEST_VERIFIED bytes=%d peer=%s\n",
			len(packet), hex.EncodeToString(peerKey))
		_ = os.Stdout.Sync()

		responsePayload := append([]byte(responsePrefix), view.payload...)
		response, buildErr := buildIPv6UDP(*publicYggAddress, *peerYggAddress,
			udpDestinationPort, udpSourcePort, responsePayload)
		if buildErr != nil {
			fmt.Fprintln(os.Stderr, "build Go UDP response:", buildErr)
			os.Exit(1)
		}
		written, writeErr := node.WriteTo(response, from)
		if writeErr != nil || written != len(response) {
			fmt.Fprintf(os.Stderr, "Go Core.WriteTo failed: bytes=%d err=%v\n", written, writeErr)
			os.Exit(1)
		}
		fmt.Printf("GO_CORE_UDP_REPLY_SENT bytes=%d\n", written)
		_ = os.Stdout.Sync()

		select {
		case command := <-ack:
			if strings.TrimSpace(command) != "ACK" {
				fmt.Fprintln(os.Stderr, "missing harness ACK after C verified UDP reply")
				os.Exit(1)
			}
		case <-time.After(15 * time.Second):
			fmt.Fprintln(os.Stderr, "timed out waiting for harness ACK")
			os.Exit(1)
		}
		fmt.Println("GO_CORE_UDP_ROUNDTRIP_CONFIRMED")
		_ = os.Stdout.Sync()
		return
	}
}
