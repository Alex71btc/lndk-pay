package com.bolt12pay.companion;

import static org.junit.Assert.*;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLConnection;
import java.net.URLStreamHandler;
import java.net.SocketTimeoutException;
import java.security.Principal;
import java.security.cert.Certificate;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLHandshakeException;
import org.junit.BeforeClass;
import org.junit.Test;

/** Synthetic transport only; never opens a socket or contacts a real host. */
public final class PushApiTransportTest {
    private static IOException failure;
    private static int attempts;
    private static FakeConnection last;

    @BeforeClass public static void syntheticHttpsTransport() {
        URL.setURLStreamHandlerFactory(protocol -> "https".equals(protocol) ? new URLStreamHandler() {
            @Override protected URLConnection openConnection(URL url) {
                attempts++;last=new FakeConnection(url);return last;
            }
        } : null);
    }

    private Throwable request(String url) throws Exception {
        attempts=0;
        Method request=PushApi.class.getDeclaredMethod("request",String.class,String.class,String.class,org.json.JSONObject.class);
        request.setAccessible(true);
        try { request.invoke(null,url,"PUT","synthetic-test-token",null);fail("Synthetic request must fail"); }
        catch (InvocationTargetException error) { return error.getCause(); }
        throw new AssertionError("Unreachable");
    }

    @Test public void certificateFailurePropagatesWithoutRetryOrTlsOverride() throws Exception {
        failure=new SSLHandshakeException("synthetic certificate failure");
        assertSame(failure,request("https://pay.example.test/api/companion/client"));
        assertEquals(1,attempts);
        assertFalse(last.getInstanceFollowRedirects());
        assertFalse(last.getUseCaches());
        assertTrue(last.disconnected);
        assertEquals("Bearer synthetic-test-token",last.getRequestProperty("Authorization"));
    }

    @Test public void connectionFailureDoesNotTryAnotherHostOrProtocol() throws Exception {
        failure=new SocketTimeoutException("synthetic connection failure");
        assertSame(failure,request("https://192.168.1.20:8092/api/companion/client"));
        assertEquals(1,attempts);
        assertEquals("192.168.1.20",last.getURL().getHost());
        assertTrue(last.disconnected);
    }

    @Test public void cleartextIsRejectedBeforeOpeningAnyConnection() throws Exception {
        assertTrue(request("http://pay.example.test/api/companion/client") instanceof IOException);
        assertEquals(0,attempts);
    }

    private static final class FakeConnection extends HttpsURLConnection {
        boolean disconnected;
        FakeConnection(URL url) { super(url); }
        @Override public int getResponseCode() throws IOException { throw failure; }
        @Override public void connect() { throw new AssertionError("No real network"); }
        @Override public void disconnect() { disconnected=true; }
        @Override public boolean usingProxy() { return false; }
        @Override public String getCipherSuite() { return "synthetic"; }
        @Override public Certificate[] getLocalCertificates() { return null; }
        @Override public Certificate[] getServerCertificates() { return null; }
        @Override public Principal getPeerPrincipal() { return null; }
        @Override public Principal getLocalPrincipal() { return null; }
    }
}
