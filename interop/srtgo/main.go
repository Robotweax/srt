// Live-mode peer built on zsiec/srtgo for the Robotweax interoperability
// harness. It transfers one byte stream in a single direction over one
// connection (caller, listener, or rendezvous) and prints one JSON line per
// lifecycle event.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	srt "github.com/zsiec/srtgo"
)

func fail(stage string, err error) {
	fmt.Printf("{\"event\":\"error\",\"stage\":%q,\"message\":%q}\n", stage, err.Error())
	os.Exit(1)
}

func send(conn *srt.Conn, path string, chunk int) (int, error) {
	payload, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	// Live mode has no flow control towards the application: pace the
	// source like a stream and leave time for retransmission at the end.
	sent := 0
	for sent < len(payload) {
		end := min(sent+chunk, len(payload))
		if _, err := conn.Write(payload[sent:end]); err != nil {
			return sent, err
		}
		sent = end
		time.Sleep(time.Millisecond)
	}
	time.Sleep(750 * time.Millisecond)
	return sent, nil
}

func receive(conn *srt.Conn, path string, want int) (int, error) {
	file, err := os.Create(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	buffer := make([]byte, 2048)
	received := 0
	for received < want {
		count, err := conn.Read(buffer)
		if count > 0 {
			if _, writeErr := file.Write(buffer[:count]); writeErr != nil {
				return received, writeErr
			}
			received += count
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return received, err
		}
	}
	return received, nil
}

func main() {
	role := flag.String("role", "", "listener, caller, or rendezvous")
	address := flag.String("address", "", "listen address or remote peer host:port")
	localAddress := flag.String("local-address", "", "local bind host:port (rendezvous only)")
	data := flag.String("data", "", "send or receive")
	path := flag.String("file", "", "input or output file")
	bytes := flag.Int("bytes", 0, "payload size")
	chunk := flag.Int("chunk", 1316, "message size")
	timeout := flag.Duration("timeout", 20*time.Second, "overall limit")
	passphraseEnv := flag.String("passphrase-env", "", "environment variable holding the passphrase")
	pbkeylen := flag.Int("pbkeylen", 16, "AES key length in bytes (16, 24, or 32)")
	cryptoMode := flag.String("crypto-mode", "", "cipher mode override: ctr or gcm")
	streamID := flag.String("streamid", "", "optional SRT stream ID")
	flag.Parse()

	if (*role != "listener" && *role != "caller" && *role != "rendezvous") ||
		(*data != "send" && *data != "receive") ||
		*address == "" || *path == "" || *bytes <= 0 || *chunk <= 0 {
		flag.Usage()
		os.Exit(2)
	}
	if (*role == "rendezvous") != (*localAddress != "") {
		fmt.Fprintln(os.Stderr, "-local-address is required iff -role is rendezvous")
		os.Exit(2)
	}
	if *role == "rendezvous" && *passphraseEnv != "" {
		// zsiec/srtgo v0.4.0 DialRendezvous ignores Passphrase; fail closed so
		// callers never mistake a cleartext rendezvous transfer for encrypted.
		fail("config", fmt.Errorf("zsiec/srtgo v0.4.0 DialRendezvous does not support encryption"))
	}

	time.AfterFunc(*timeout, func() {
		fmt.Println("{\"event\":\"error\",\"stage\":\"timeout\",\"message\":\"overall limit reached\"}")
		os.Exit(3)
	})

	config := srt.DefaultConfig()
	config.ConnTimeout = 10 * time.Second
	if *streamID != "" {
		config.StreamID = *streamID
	}
	if *passphraseEnv != "" {
		config.Passphrase = os.Getenv(*passphraseEnv)
		if config.Passphrase == "" {
			fail("passphrase", fmt.Errorf("%s is unset", *passphraseEnv))
		}
		if *pbkeylen != 16 && *pbkeylen != 24 && *pbkeylen != 32 {
			fail("config", fmt.Errorf("invalid pbkeylen %d", *pbkeylen))
		}
		config.KeyLength = *pbkeylen
		switch *cryptoMode {
		case "":
			config.CryptoMode = 0
		case "ctr":
			config.CryptoMode = 1
		case "gcm":
			config.CryptoMode = 2
		default:
			fail("config", fmt.Errorf("invalid crypto-mode %q", *cryptoMode))
		}
	}

	var conn *srt.Conn
	var err error
	switch *role {
	case "listener":
		listener, listenErr := srt.Listen(*address, config)
		if listenErr != nil {
			fail("listen", listenErr)
		}
		defer listener.Close()
		fmt.Println("{\"event\":\"ready\"}")
		if conn, err = listener.Accept(); err != nil {
			fail("accept", err)
		}
	case "caller":
		if conn, err = srt.Dial(*address, config); err != nil {
			fail("connect", err)
		}
	case "rendezvous":
		if conn, err = srt.DialRendezvous(*localAddress, *address, config); err != nil {
			fail("connect", err)
		}
	}
	fmt.Println("{\"event\":\"connected\"}")

	var count int
	if *data == "send" {
		count, err = send(conn, *path, *chunk)
	} else {
		count, err = receive(conn, *path, *bytes)
	}
	conn.Close()
	if err != nil {
		fail(*data, err)
	}
	fmt.Printf("{\"event\":\"done\",\"data\":%q,\"bytes\":%d}\n", *data, count)
	if count != *bytes {
		os.Exit(1)
	}
}
