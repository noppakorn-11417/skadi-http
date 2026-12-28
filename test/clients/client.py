# python3 client.py <folder> <port> [openssl]: several requests on one connection, and then another one with a ticket.
import socket, ssl, sys

folder, port, library = sys.argv[1], int(sys.argv[2]), len(sys.argv) > 3 and sys.argv[3] == "openssl"

def says(what, good, got): print(f"{'ok' if good else 'WRONG':8}{'Python with ' + ' '.join(ssl.OPENSSL_VERSION.split()[:2]) + ', ' + what:46} {got}")

def ask(name, session=None):
    context = ssl.create_default_context(cafile=folder + "/both.pem") if ask.context is None else ask.context
    ask.context = context
    context.set_alpn_protocols(["h2", "http/1.1"])
    with context.wrap_socket(socket.create_connection(("127.0.0.1", port), 5), server_hostname=name, session=session) as c:
        f, sizes = c.makefile("rb"), []
        for path in ("/now/7", "/big/300000/5", "/now/8"):
            c.sendall(f"GET {path} HTTP/1.1\r\nhost: a\r\n\r\n".encode())
            size = 0
            while (line := f.readline()) not in (b"\r\n", b""):
                if line.lower().startswith(b"content-length:"): size = int(line.split(b":")[1])
            sizes.append(len(f.read(size)))
        return sizes, c.version(), c.selected_alpn_protocol(), c.session_reused, c.session

ask.context = None
for name in ("localhost", "c.test"):
    try:
        *got, session = ask(name)
        says(name, got == [[5, 300000, 5], got[1], "http/1.1", False] and got[1] == ("TLSv1.3" if ssl.HAS_TLSv1_3 else "TLSv1.2"), got)
        *got, session = ask(name, session)
        says(name + " with a ticket", got[0] == [5, 300000, 5] and got[3], got)
    except (OSError, EOFError) as e:
        # Whoever is so old that he does not know TLS 1.3 only gets in with OpenSSL.
        says(name, not ssl.HAS_TLSv1_3 and not library and "version" in str(e), e)
