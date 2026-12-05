package com.bolt12pay.companion;

import static org.junit.Assert.*;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;
import java.nio.ByteBuffer;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;

public final class PairingQrScannerTest {
    private static final String VAPID="BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    private static final String PAIRING="bolt12pay://pair?server=https%3A%2F%2Fpay.example.test&token="
            +"A".repeat(43)+"&vapid="+VAPID+"&mode=browser";

    private byte[] qr(String content,int size,boolean rotated,boolean inverted) throws Exception {
        Map<EncodeHintType,Object> hints=new EnumMap<>(EncodeHintType.class);
        hints.put(EncodeHintType.ERROR_CORRECTION,ErrorCorrectionLevel.M);
        BitMatrix matrix=new QRCodeWriter().encode(content,BarcodeFormat.QR_CODE,size,size,hints);
        byte[] image=new byte[size*size];
        for (int y=0;y<size;y++) for (int x=0;x<size;x++) {
            boolean dark=rotated ? matrix.get(y,size-1-x) : matrix.get(x,y);
            image[y*size+x]=(byte)((dark^inverted) ? 0 : 255);
        }
        return image;
    }

    @Test public void actualQrDecodingUsesTheLegacyV042PairingFormatUnchanged() throws Exception {
        for (String content:new String[]{PAIRING,PAIRING+"&client_info=1",PAIRING.replace("&mode=browser","")}) {
            String decoded=new PairingQrDecoder().decode(qr(content,480,false,false),480,480);
            assertEquals(content,decoded);
            PairingScanState state=new PairingScanState();long generation=state.resume();
            PairingScanState.Decision result=state.offer(decoded,generation);
            assertEquals(PairingScanState.Kind.READY,result.kind);
            assertEquals("https://pay.example.test",PairingLink.parse(result.content).serverUrl);
            assertTrue(state.deliver(result));
        }
    }

    @Test public void decoderHandlesRotationAndInvertedDisplayWithoutImageFiles() throws Exception {
        for (boolean rotated:new boolean[]{false,true}) for (boolean inverted:new boolean[]{false,true}) {
            assertEquals(PAIRING,new PairingQrDecoder().decode(qr(PAIRING,480,rotated,inverted),480,480));
        }
    }

    @Test public void urlsPaymentsAndMalformedCodesCannotBecomePairingResults() throws Exception {
        for (String content:new String[]{"https://example.test/", "lightning:lno1synthetic", "bitcoin:synthetic",
                "bolt12pay://return",PAIRING.replace("https%3A","http%3A"),PAIRING+"#fragment",
                PAIRING.replace("//pair?","//user@pair?"),PAIRING.replace("//pair?","//pair/other?"),
                PAIRING+"&token="+"B".repeat(43),PAIRING.replace("%3A","%ZZ")}) {
            PairingScanState state=new PairingScanState();long generation=state.resume();
            String decoded=new PairingQrDecoder().decode(qr(content,480,false,false),480,480);
            assertEquals(content,decoded);
            PairingScanState.Decision result=state.offer(decoded,generation);
            assertEquals(PairingScanState.Kind.INVALID,result.kind);
            assertNull(result.content);
            assertFalse(state.deliver(result));
        }
    }

    @Test public void invalidFramesDoNotConsumeAValidCodeOrRepeatWarnings() {
        PairingScanState state=new PairingScanState();long generation=state.resume();
        assertEquals(PairingScanState.Kind.INVALID,state.offer("invalid",generation).kind);
        assertEquals(PairingScanState.Kind.IGNORED,state.offer("invalid",generation).kind);
        assertTrue(state.deliver(state.offer(PAIRING,generation)));
    }

    @Test public void repeatedFramesCanDeliverOnlyOnce() {
        PairingScanState state=new PairingScanState();long generation=state.resume();
        PairingScanState.Decision first=state.offer(PAIRING,generation);
        assertEquals(PairingScanState.Kind.IGNORED,state.offer(PAIRING,generation).kind);
        assertTrue(state.deliver(first));assertFalse(state.deliver(first));
        assertEquals(PairingScanState.Kind.IGNORED,state.offer(PAIRING,state.resume()).kind);
    }

    @Test public void concurrentFramesHaveOnlyOneClaim() throws Exception {
        PairingScanState state=new PairingScanState();long generation=state.resume();
        AtomicInteger claims=new AtomicInteger();CountDownLatch ready=new CountDownLatch(8),start=new CountDownLatch(1);
        Thread[] threads=new Thread[8];
        for (int n=0;n<threads.length;n++) {
            threads[n]=new Thread(() -> {
                ready.countDown();
                try { start.await(); } catch (InterruptedException error) { throw new AssertionError(error); }
                if (state.offer(PAIRING,generation).kind==PairingScanState.Kind.READY) claims.incrementAndGet();
            });threads[n].start();
        }
        ready.await();start.countDown();for (Thread thread:threads) thread.join();
        assertEquals(1,claims.get());
    }

    @Test public void cancellationAndPauseDiscardFramesAndQueuedResults() {
        PairingScanState state=new PairingScanState();long old=state.resume();
        PairingScanState.Decision queued=state.offer(PAIRING,old);
        state.pause();
        assertFalse(state.deliver(queued));
        assertEquals(PairingScanState.Kind.IGNORED,state.offer(PAIRING,old).kind);
        long resumed=state.resume();
        assertFalse(state.deliver(queued));
        assertTrue(state.deliver(state.offer(PAIRING,resumed)));
    }

    @Test public void parsedScanStillUsesExistingEndpointAndInstanceRules() {
        PairingScanState state=new PairingScanState();long generation=state.resume();
        PairingLink link=PairingLink.parse(state.offer(PAIRING,generation).content);
        assertFalse(PairingEndpointPolicy.needsConfirmation(null,link.serverUrl));
        assertFalse(PairingEndpointPolicy.needsConfirmation(link.serverUrl,link.serverUrl));
        assertTrue(PairingEndpointPolicy.needsConfirmation("https://192.168.1.20:8092",link.serverUrl));
        assertTrue(PairingEndpointPolicy.needsConfirmation("https://other.example.test",link.serverUrl));
    }

    @Test public void paddedAndInterleavedLuminanceFramesArePackedWithoutChangingTheBuffer() {
        ByteBuffer frame=ByteBuffer.wrap(new byte[]{99,10,0,20,0,30,0,40,0,50,0,60});
        frame.position(1);
        assertArrayEquals(new byte[]{10,20,30,40,50,60},PairingQrDecoder.luminance(frame,3,2,6,2));
        assertEquals(1,frame.position());
        assertArrayEquals(new byte[]{10,20,30,40},PairingQrDecoder.luminance(ByteBuffer.wrap(new byte[]{10,20,9,30,40}),2,2,3,1));
    }

    @Test public void truncatedOrOversizedFramesAreRejectedAndBlankFramesStaySilent() {
        assertThrows(IllegalArgumentException.class,() -> PairingQrDecoder.luminance(ByteBuffer.allocate(4),3,3,3,1));
        assertThrows(IllegalArgumentException.class,() -> PairingQrDecoder.luminance(ByteBuffer.allocate(4),Integer.MAX_VALUE,4,4,1));
        assertThrows(IllegalArgumentException.class,() -> PairingQrDecoder.luminance(ByteBuffer.allocate(4),3,1,2,1));
        assertNull(new PairingQrDecoder().decode(new byte[64*64],64,64));
        assertNull(new PairingQrDecoder().decode(new byte[1],Integer.MAX_VALUE,2));
        assertNull(PairingLink.parse("x".repeat(4097)));
    }
}
