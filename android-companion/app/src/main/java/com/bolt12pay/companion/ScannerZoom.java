package com.bolt12pay.companion;

/** Camera-reported bounds and sensor crop geometry, independent of preview scaling. */
final class ScannerZoom {
    enum Mode { NONE, RATIO, CROP }
    static final int STEPS=1000;
    final Mode mode;
    final float minimum, maximum;
    private final int left,top,right,bottom;

    private ScannerZoom(Mode mode,float minimum,float maximum,int left,int top,int right,int bottom) {
        this.mode=mode;this.minimum=minimum;this.maximum=maximum;
        this.left=left;this.top=top;this.right=right;this.bottom=bottom;
    }

    static ScannerZoom none() { return new ScannerZoom(Mode.NONE,1,1,0,0,0,0); }

    static ScannerZoom ratio(float minimum,float maximum) {
        if (!Float.isFinite(minimum) || !Float.isFinite(maximum) || minimum<=0
                || minimum>1 || maximum<1 || maximum<=minimum) return none();
        return new ScannerZoom(Mode.RATIO,minimum,maximum,0,0,0,0);
    }

    static ScannerZoom crop(float maximum,int left,int top,int right,int bottom) {
        if (!Float.isFinite(maximum) || maximum<=1 || left<0 || top<0 || right<=left || bottom<=top) return none();
        return new ScannerZoom(Mode.CROP,1,maximum,left,top,right,bottom);
    }

    boolean supported() { return mode!=Mode.NONE; }
    float clamp(float value) { return Math.max(minimum,Math.min(maximum,Float.isFinite(value) ? value : 1)); }

    float scaled(float value,float factor) {
        if (!Float.isFinite(factor) || factor<=0) return clamp(value);
        return (float)Math.max(minimum,Math.min(maximum,(double)clamp(value)*factor));
    }

    float at(int progress) {
        if (!supported()) return 1;
        if (progress<=0) return minimum;
        if (progress>=STEPS) return maximum;
        double position=Math.max(0,Math.min(STEPS,progress))/(double)STEPS;
        return clamp((float)(minimum*Math.pow((double)maximum/minimum,position)));
    }

    int progress(float value) {
        if (!supported()) return 0;
        return Math.max(0,Math.min(STEPS,(int)Math.round(STEPS*Math.log((double)clamp(value)/minimum)/Math.log((double)maximum/minimum))));
    }

    int[] cropRegion(float value) {
        if (mode!=Mode.CROP) throw new IllegalStateException("Sensor crop is not the selected zoom control");
        float zoom=clamp(value);
        int width=right-left,height=bottom-top;
        // Round up so the requested crop never exceeds the reported maximum zoom.
        int cropWidth=Math.min(width,Math.max(1,(int)Math.ceil(width/(double)zoom)));
        int cropHeight=Math.min(height,Math.max(1,(int)Math.ceil(height/(double)zoom)));
        int x=left+(width-cropWidth)/2,y=top+(height-cropHeight)/2;
        return new int[]{x,y,x+cropWidth,y+cropHeight};
    }
}
