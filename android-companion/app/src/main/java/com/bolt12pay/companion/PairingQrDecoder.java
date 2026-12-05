package com.bolt12pay.companion;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.LuminanceSource;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.nio.ByteBuffer;
import java.util.EnumMap;
import java.util.Map;

/** QR-only decoder. Frames stay in memory and never enter a file or network API. */
final class PairingQrDecoder {
    private static final int MAX_PIXELS=1920*1080;
    private final QRCodeReader reader=new QRCodeReader();
    private final Map<DecodeHintType,Object> hints=new EnumMap<>(DecodeHintType.class);

    PairingQrDecoder() {
        hints.put(DecodeHintType.TRY_HARDER,Boolean.TRUE);
        hints.put(DecodeHintType.CHARACTER_SET,"UTF-8");
    }

    String decode(byte[] luminance,int width,int height) {
        if (width<=0 || height<=0 || (long)width*height>MAX_PIXELS
                || luminance==null || (long)width*height>luminance.length) return null;
        LuminanceSource source=new PlanarYUVLuminanceSource(luminance,width,height,0,0,width,height,false);
        for (int attempt=0;attempt<2;attempt++) {
            try {
                return reader.decode(new BinaryBitmap(new HybridBinarizer(attempt==0 ? source : source.invert())),hints).getText();
            } catch (ReaderException ignored) {
                // Missing/unreadable QR codes are normal camera frames; never log frame contents.
            } finally { reader.reset(); }
        }
        return null;
    }

    static byte[] luminance(ByteBuffer buffer,int width,int height,int rowStride,int pixelStride) {
        if (buffer==null || width<=0 || height<=0 || rowStride<=0 || pixelStride<=0
                || (long)width*height>MAX_PIXELS || (long)(width-1)*pixelStride>=rowStride) {
            throw new IllegalArgumentException("Invalid camera frame dimensions");
        }
        ByteBuffer view=buffer.duplicate();
        int base=view.position();
        if ((long)base+(long)(height-1)*rowStride+(long)(width-1)*pixelStride>=view.limit()) {
            throw new IllegalArgumentException("Truncated camera frame");
        }
        byte[] packed=new byte[width*height];
        for (int y=0;y<height;y++) {
            int row=base+y*rowStride;
            for (int x=0;x<width;x++) packed[y*width+x]=view.get(row+x*pixelStride);
        }
        return packed;
    }
}
