#!/usr/bin/env python3
"""Patch irbis-sh/zen-desktop internal/proxy/proxy.go so L3 VPN CONNECT <IP>:443
peeks the TLS ClientHello SNI instead of skipping MITM on raw IP destinations."""
import sys

path = sys.argv[1]
with open(path, "r", encoding="utf-8") as f:
    src = f.read()

old = """\thost, _, err := net.SplitHostPort(connReq.Host)
\tif err != nil {
\t\tlog.Printf("splitting host and port(%s): %v", redacted.Redacted(connReq.Host), err)
\t\treturn
\t}

\t// The local-endpoint check runs before every path that could tunnel:
\t// a tunnel would dial the hostname for real, and nothing out there
\t// answers for it. Checking first also keeps a TLS failure that lands the
\t// host on transparentHosts from silently breaking the endpoint until
\t// restart.
\tisLocal := p.isLocalEndpoint(host)

\tif !isLocal && !shouldFilter {
\t\ttunnel(clientConn, connReq, p.netDialer.DialContext)
\t\treturn
\t}

\tif !isLocal && (!p.shouldMITM(host) || net.ParseIP(host) != nil) {
\t\t// TODO: implement upstream certificate sniffing
\t\t// https://docs.mitmproxy.org/stable/concepts-howmitmproxyworks/#complication-1-whats-the-remote-hostname
\t\ttunnel(clientConn, connReq, p.dial)
\t\treturn
\t}

\ttlsCert, err := p.certGenerator.GetCertificate(host)
\tif err != nil {
\t\tlog.Printf("getting certificate(%s): %v", redacted.Redacted(connReq.Host), err)
\t\treturn
\t}

\tif _, err := clientConn.Write([]byte("HTTP/1.1 200 OK\\r\\n\\r\\n")); err != nil {
\t\tlog.Printf("writing 200 OK to client(%s): %v", redacted.Redacted(connReq.Host), err)
\t\treturn
\t}

\ttlsConfig := &tls.Config{
\t\tCertificates: []tls.Certificate{*tlsCert},
\t\tNextProtos:   []string{"h2", "http/1.1"},
\t\tMinVersion:   tls.VersionTLS12,
\t}

\tvar (
\t\ttlsClientConn = clientConn
\t\tupstream      = p.requestTransport
\t)
\tif !isLocal {
\t\thello, err := readClientHello(clientConn)
\t\ttlsClientConn = newReplayConn(clientConn, hello)
\t\t// A read error needs no handling here: the handshake below reads the same bytes
\t\t// and reports any problem itself.
\t\tif err == nil {
\t\t\tupstream = p.mirroringTransport(hello)
\t\t\t// A request still in flight when the client hangs up can return its connection
\t\t\t// to the pool after this runs. An HTTP/1.1 connection then closes at once, but an
\t\t\t// HTTP/2 one stays open until idleConnTimeout.
\t\t\tdefer upstream.CloseIdleConnections()
\t\t}
\t}"""

new = """\thost, port, err := net.SplitHostPort(connReq.Host)
\tif err != nil {
\t\tlog.Printf("splitting host and port(%s): %v", redacted.Redacted(connReq.Host), err)
\t\treturn
\t}

\tisLocal := p.isLocalEndpoint(host)

\tif !isLocal && !shouldFilter {
\t\ttunnel(clientConn, connReq, p.netDialer.DialContext)
\t\treturn
\t}

\tvar (
\t\ttlsClientConn = clientConn
\t\tupstream      = p.requestTransport
\t\tsent200       = false
\t\thelloRead     = false
\t\thello         []byte
\t\thelloErr      error
\t)

\tif !isLocal && net.ParseIP(host) != nil {
\t\tif port != "443" {
\t\t\ttunnel(clientConn, connReq, p.dial)
\t\t\treturn
\t\t}
\t\t// L3 VPN sends CONNECT <ip>:443. Respond 200 OK, peek TLS ClientHello SNI,
\t\t// and either MITM under the SNI hostname or transparently relay raw bytes.
\t\tif _, err := clientConn.Write([]byte("HTTP/1.1 200 OK\\r\\n\\r\\n")); err != nil {
\t\t\tlog.Printf("writing 200 OK to client(%s): %v", redacted.Redacted(connReq.Host), err)
\t\t\treturn
\t\t}
\t\tsent200 = true
\t\thello, helloErr = readClientHello(clientConn)
\t\thelloRead = true
\t\ttlsClientConn = newReplayConn(clientConn, hello)
\t\tsni := ""
\t\tif helloErr == nil {
\t\t\tsni = extractSNI(hello)
\t\t}
\t\tif sni == "" || (!p.isLocalEndpoint(sni) && !p.shouldMITM(sni)) {
\t\t\tremoteConn, err := p.dial(connReq.Context(), "tcp", connReq.Host)
\t\t\tif err != nil {
\t\t\t\treturn
\t\t\t}
\t\t\tdefer remoteConn.Close()
\t\t\tlinkBidirectionalTunnel(tlsClientConn, remoteConn)
\t\t\treturn
\t\t}
\t\thost = sni
\t\tconnReq.Host = net.JoinHostPort(sni, port)
\t\tisLocal = p.isLocalEndpoint(host)
\t} else if !isLocal && !p.shouldMITM(host) {
\t\ttunnel(clientConn, connReq, p.dial)
\t\treturn
\t}

\ttlsCert, err := p.certGenerator.GetCertificate(host)
\tif err != nil {
\t\tlog.Printf("getting certificate(%s): %v", redacted.Redacted(connReq.Host), err)
\t\treturn
\t}

\tif !sent200 {
\t\tif _, err := clientConn.Write([]byte("HTTP/1.1 200 OK\\r\\n\\r\\n")); err != nil {
\t\t\tlog.Printf("writing 200 OK to client(%s): %v", redacted.Redacted(connReq.Host), err)
\t\t\treturn
\t\t}
\t}

\ttlsConfig := &tls.Config{
\t\tCertificates: []tls.Certificate{*tlsCert},
\t\tNextProtos:   []string{"h2", "http/1.1"},
\t\tMinVersion:   tls.VersionTLS12,
\t}

\tif !isLocal {
\t\tif !helloRead {
\t\t\thello, helloErr = readClientHello(clientConn)
\t\t\ttlsClientConn = newReplayConn(clientConn, hello)
\t\t}
\t\tif helloErr == nil {
\t\t\tupstream = p.mirroringTransport(hello)
\t\t\tdefer upstream.CloseIdleConnections()
\t\t}
\t}"""

if old not in src:
    sys.stderr.write("ERROR: expected proxyConnect block not found in proxy.go\n")
    sys.exit(1)

with open(path, "w", encoding="utf-8") as f:
    f.write(src.replace(old, new, 1))
print("Patched proxy.go successfully")
