// Copyright 2011 Andy Balholm. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Network connections and request dispatch for the ICAP server.

package icap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

// DefaultMaxPreviewBytes is the default maximum number of bytes read from a preview body.
const DefaultMaxPreviewBytes = 64 * 1024 // 64 KiB

// Handler Objects implementing the Handler interface can be registered
// to serve ICAP requests.
//
// ServeICAP should write reply headers and data to the ResponseWriter
// and then return.
type Handler interface {
	ServeICAP(ResponseWriter, *Request)
}

// The HandlerFunc type is an adapter to allow the use of
// ordinary functions as ICAP handlers.  If f is a function
// with the appropriate signature, HandlerFunc(f) is a
// Handler object that calls f.
type HandlerFunc func(ResponseWriter, *Request)

// ServeICAP calls f(w, r).
func (f HandlerFunc) ServeICAP(w ResponseWriter, r *Request) {
	f(w, r)
}

// A conn represents the server side of an ICAP connection.
type conn struct {
	remoteAddr string            // network address of remote side
	handler    Handler           // request handler
	rwc        net.Conn          // i/o connection
	buf        *bufio.ReadWriter // buffered rwc
}

// Create new connection from rwc.
func newConn(rwc net.Conn, handler Handler) (c *conn, err error) {
	c = new(conn)
	c.remoteAddr = rwc.RemoteAddr().String()
	c.handler = handler
	c.rwc = rwc
	br := bufio.NewReaderSize(rwc, 65536)
	bw := bufio.NewWriterSize(rwc, 65536)
	c.buf = bufio.NewReadWriter(br, bw)

	return c, nil
}

// Read next request from connection.
func (c *conn) readRequest(ctx context.Context, maxPreviewBytes int) (w *respWriter, err error) {
	var req *Request
	if req, err = ReadRequest(ctx, c.buf, maxPreviewBytes); err != nil {
		return nil, err
	}
	if req == nil {
		req = new(Request)
	} else {
		req.RemoteAddr = c.remoteAddr
	}

	w = new(respWriter)
	w.conn = c
	w.req = req
	w.header = make(http.Header)
	return w, err
}

// Close the connection.
func (c *conn) close() {
	if c.buf != nil {
		if err := c.buf.Flush(); err != nil {
			log.Printf("cannot flush conn buffer : %s", err)
		}
		c.buf = nil
	}
	if c.rwc != nil {
		if err := c.rwc.Close(); err != nil {
			log.Printf("cannot close conn : %s", err)
		}
		c.rwc = nil
	}
}

// write400 sends a minimal ICAP 400 Bad Request response directly to the
// connection buffer and flushes it. Used when no respWriter exists yet.
func (c *conn) write400() {
	_, err := fmt.Fprintf(c.buf, "ICAP/1.0 400 Bad Request\r\nConnection: close\r\nEncapsulated: null-body=0\r\n\r\n")
	if err != nil {
		log.Printf("icap: write400: %s", err)
		return
	}
	if err := c.buf.Flush(); err != nil {
		log.Printf("icap: write400 flush: %s", err)
	}
}

// Serve a new connection.
func (c *conn) serve(ctx context.Context, maxPreviewBytes int, readTimeout time.Duration) {
	connDone := make(chan struct{})
	defer close(connDone)
	go func() {
		select {
		case <-ctx.Done():
			// Interrupt any blocking read/write so the serve loop exits promptly.
			_ = c.rwc.SetDeadline(time.Now())
		case <-connDone:
		}
	}()

	defer func() {
		err := recover()
		if err == nil {
			return
		}

		var buf bytes.Buffer
		fmt.Fprintf(&buf, "icap: panic serving %v: %v\n", c.remoteAddr, err)
		buf.Write(debug.Stack())
		log.Print(buf.String())
	}()
	for {
		var w *respWriter
		w, err := c.readRequest(ctx, maxPreviewBytes)
		// In a case of parsing error there should be an option to handle a dummy request to not fail the whole service.
		if w == nil {
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				log.Printf("icap: bad request from %s: %v", c.remoteAddr, err)
				c.write400()
			}
			break
		}
		if err != nil {
			log.Println("error while reading request:", err)
			break
		}

		c.handler.ServeICAP(w, w.req)
		w.finishRequest()
		if strings.EqualFold(w.header.Get("Connection"), "close") {
			break
		}
		if readTimeout != 0 {
			if err := c.rwc.SetReadDeadline(time.Now().Add(readTimeout)); err != nil {
				log.Printf("icap: set read deadline: %s", err)
			}
		}
	}

	c.close()
}

// A Server defines parameters for running an ICAP server.
type Server struct {
	Addr            string  // TCP address to listen on, ":1344" if empty
	Handler         Handler // handler to invoke
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	DebugLevel      int
	MaxPreviewBytes int // maximum bytes read from a preview body; 0 means DefaultMaxPreviewBytes
}

// ListenAndServe listens on the TCP network address srv.Addr and then
// calls Serve to handle requests on incoming connections.  If
// srv.Addr is blank, ":1344" is used.
func (srv *Server) ListenAndServe(ctx context.Context) error {
	addr := srv.Addr
	if addr == "" {
		addr = ":1344"
	}
	var nlc net.ListenConfig
	l, err := nlc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return srv.Serve(ctx, l)
}

// ListenAndServeTLS ---
func (srv *Server) ListenAndServeTLS(ctx context.Context, cert, key string) error {
	cer, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return err
	}
	addr := srv.Addr
	if addr == "" {
		addr = ":1344"
	}

	config := &tls.Config{
		Certificates: []tls.Certificate{cer},
		MinVersion:   tls.VersionTLS12,
	}
	l, err := tls.Listen("tcp", addr, config)
	if err != nil {
		return err
	}
	return srv.Serve(ctx, l)
}

// Serve accepts incoming connections on the Listener l, creating a
// new service thread for each.  The service threads read requests and
// then call srv.Handler to reply to them.
func (srv *Server) Serve(ctx context.Context, l net.Listener) error {
	var once sync.Once
	closeListener := func() {
		once.Do(func() {
			if err := l.Close(); err != nil {
				log.Printf("icap: error closing listener: %v", err)
			}
		})
	}
	defer closeListener()

	go func() {
		<-ctx.Done()
		closeListener()
	}()

	handler := srv.Handler
	if handler == nil {
		handler = DefaultServeMux
	}

	for {
		rw, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				log.Printf("icap: Accept error: %v", err)
				continue
			}
			return err
		}
		if srv.ReadTimeout != 0 {
			if err := rw.SetReadDeadline(time.Now().Add(srv.ReadTimeout)); err != nil {
				log.Printf("cannot set read deadline : %s", err)
			}
		}
		if srv.WriteTimeout != 0 {
			if err := rw.SetWriteDeadline(time.Now().Add(srv.WriteTimeout)); err != nil {
				log.Printf("cannot set writer deadline : %s", err)
			}
		}
		c, err := newConn(rw, handler)
		if err != nil {
			continue
		}
		maxPreview := srv.MaxPreviewBytes
		if maxPreview == 0 {
			maxPreview = DefaultMaxPreviewBytes
		}
		go c.serve(ctx, maxPreview, srv.ReadTimeout)
	}
}

// Serve accepts incoming ICAP connections on the listener l,
// creating a new service thread for each.  The service threads
// read requests and then call handler to reply to them.
func Serve(ctx context.Context, l net.Listener, handler Handler) error {
	srv := &Server{Handler: handler}
	return srv.Serve(ctx, l)
}

// ListenAndServe listens on the TCP network address addr
// and then calls Serve with handler to handle requests
// on incoming connections.
func ListenAndServe(ctx context.Context, addr string, handler Handler) error {
	server := &Server{Addr: addr, Handler: handler}
	return server.ListenAndServe(ctx)
}

// ListenAndServeTLS --
func ListenAndServeTLS(ctx context.Context, addr, cert, key string, handler Handler) error {
	server := &Server{Addr: addr, Handler: handler}
	return server.ListenAndServeTLS(ctx, cert, key)
}
