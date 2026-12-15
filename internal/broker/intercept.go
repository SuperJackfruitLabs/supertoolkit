package broker

import (
	"crypto/tls"
	"net"
	"net/http"

	"golang.org/x/net/http2"
)

// interceptTLS serves the requests of one intercepted tunnel. It holds the
// service's name, not its policy: each request looks its policy up afresh.
func (b *Broker) interceptTLS(client net.Conn, host, svcName string) {
	b.serveTLS(client, host, func(w http.ResponseWriter, r *http.Request, proto string) {
		b.forward(w, r, host, proto, svcName)
	})
}

// serveTLS terminates TLS for host with a leaf from the broker's CA and serves each request of
// the connection with serve.
func (b *Broker) serveTLS(client net.Conn, host string, serve func(http.ResponseWriter, *http.Request, string)) {
	leaf, err := b.ca.leafFor(host)
	if err != nil {
		b.log.Error("could not mint a leaf", "host", host, "error", err)
		return
	}
	tc := tls.Server(client, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	})
	if err := tc.Handshake(); err != nil {
		// The client refused our CA. This is the loud failure mode, and it is
		// the safe one: nothing proceeded.
		b.log.Warn("client refused the broker certificate", "host", host, "error", err)
		return
	}
	defer tc.Close()

	proto := tc.ConnectionState().NegotiatedProtocol
	if proto == "" {
		proto = "http/1.1"
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serve(w, r, proto)
	})
	if proto == "h2" {
		b.h2.Add(1)
		(&http2.Server{}).ServeConn(tc, &http2.ServeConnOpts{Handler: h})
		return
	}
	b.h1.Add(1)
	// A one-connection server returns when its connection closes; that is its end, not a fault.
	_ = (&http.Server{Handler: h}).Serve(newSingleConnListener(tc))
}
