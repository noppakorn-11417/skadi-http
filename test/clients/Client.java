// java Client.java <folder> <port>: twice for each name.
import java.io.*; import java.net.*; import java.security.*; import java.security.cert.*; import javax.net.ssl.*;

public class Client {
  public static void main(String[] a) throws Exception {
    KeyStore k = KeyStore.getInstance(KeyStore.getDefaultType()); k.load(null);
    for (int i = 0; i < 2; i++) k.setCertificateEntry("c" + i, CertificateFactory.getInstance("X.509").generateCertificate(new FileInputStream(a[0] + "/" + i + ".pem")));
    TrustManagerFactory t = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()); t.init(k);
    SSLContext c = SSLContext.getInstance("TLS"); c.init(null, t.getTrustManagers(), null);
    int port = Integer.parseInt(a[1]);
    for (String name : new String[]{"localhost", "localhost", "c.test", "c.test"}) {
      String got; boolean good = false;
      try (SSLSocket s = (SSLSocket) c.getSocketFactory().createSocket(new Socket("127.0.0.1", port), name, port, true)) {
        SSLParameters p = s.getSSLParameters();
        p.setServerNames(java.util.List.of(new SNIHostName(name))); p.setEndpointIdentificationAlgorithm("HTTPS"); p.setApplicationProtocols(new String[]{"http/1.1"});
        s.setSSLParameters(p);
        s.startHandshake();
        s.getOutputStream().write("GET /big/300000/5 HTTP/1.1\r\nhost: a\r\nconnection: close\r\n\r\n".getBytes());
        int n = s.getInputStream().readAllBytes().length;
        got = n + " bytes, " + s.getSession().getProtocol() + ", " + s.getSession().getCipherSuite() + ", " + s.getApplicationProtocol();
        good = n > 300000 && n < 300400 && s.getSession().getProtocol().equals("TLSv1.3") && s.getApplicationProtocol().equals("http/1.1");
      } catch (IOException e) { got = e.toString(); }
      System.out.println(String.format("%-8s%-46s %s", good ? "ok" : "WRONG", "Java " + System.getProperty("java.version") + ", " + name, got));
    }
  }
}
