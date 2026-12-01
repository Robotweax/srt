// Live-mode peer built on gosrt for the Robotweax interoperability harness.
// It transfers one byte stream in a single direction over one connection
// and prints one JSON line per event.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	gosrt "github.com/datarhei/gosrt"
)

func fail(stage string, err error) {
	fmt.Printf("{\"event\":\"error\",\"stage\":%q,\"message\":%q}\n", stage, err.Error())
	os.Exit(1)
}

func send(conn gosrt.Conn, path string, chunk int) (int, error) {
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

func receive(conn gosrt.Conn, path string, want int) (int, error) {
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
	role := flag.String("role", "", "listener or caller")
	address := flag.String("address", "", "host:port")
	data := flag.String("data", "", "send or receive")
	path := flag.String("file", "", "input or output file")
	bytes := flag.Int("bytes", 0, "payload size")
	chunk := flag.Int("chunk", 1316, "message size")
	timeout := flag.Duration("timeout", 20*time.Second, "overall limit")
	passphraseEnv := flag.String("passphrase-env", "", "environment variable holding the passphrase")
	flag.Parse()
	if (*role != "listener" && *role != "caller") ||
		(*data != "send" && *data != "receive") ||
		*address == "" || *path == "" || *bytes <= 0 || *chunk <= 0 {
		flag.Usage()
		os.Exit(2)
	}
	time.AfterFunc(*timeout, func() {
		fmt.Println("{\"event\":\"error\",\"stage\":\"timeout\",\"message\":\"overall limit reached\"}")
		os.Exit(3)
	})

	config := gosrt.DefaultConfig()
	if *passphraseEnv != "" {
		config.Passphrase = os.Getenv(*passphraseEnv)
		if config.Passphrase == "" {
			fail("passphrase", fmt.Errorf("%s is unset", *passphraseEnv))
		}
		config.PBKeylen = 16
	}
	var conn gosrt.Conn
	if *role == "listener" {
		listener, err := gosrt.Listen("srt", *address, config)
		if err != nil {
			fail("listen", err)
		}
		defer listener.Close()
		fmt.Println("{\"event\":\"ready\"}")
		request, err := listener.Accept2()
		if err != nil {
			fail("accept", err)
		}
		// A gosrt listener takes the passphrase per connection request.
		if request.IsEncrypted() != (config.Passphrase != "") {
			request.Reject(gosrt.REJ_UNSECURE)
			fail("accept", fmt.Errorf("caller encryption does not match the listener"))
		}
		if config.Passphrase != "" {
			if err := request.SetPassphrase(config.Passphrase); err != nil {
				request.Reject(gosrt.REJ_BADSECRET)
				fail("accept", err)
			}
		}
		if conn, err = request.Accept(); err != nil {
			fail("accept", err)
		}
	} else {
		var err error
		if conn, err = gosrt.Dial("srt", *address, config); err != nil {
			fail("connect", err)
		}
	}
	fmt.Println("{\"event\":\"connected\"}")

	var count int
	var err error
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
