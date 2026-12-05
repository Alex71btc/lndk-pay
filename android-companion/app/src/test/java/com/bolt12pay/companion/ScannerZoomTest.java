package com.bolt12pay.companion;

import static org.junit.Assert.*;
import org.junit.Test;

public final class ScannerZoomTest {
    @Test public void ratioUsesTheReportedRangeIncludingUltrawide() {
        ScannerZoom zoom=ScannerZoom.ratio(0.5f,8);
        assertEquals(ScannerZoom.Mode.RATIO,zoom.mode);
        assertEquals(0.5f,zoom.at(0),0);
        assertEquals(8,zoom.at(ScannerZoom.STEPS),0);
        assertEquals(0.5f,zoom.clamp(0.1f),0);
        assertEquals(8,zoom.clamp(100),0);
        assertEquals(1,zoom.clamp(Float.NaN),0);
        assertThrows(IllegalStateException.class,() -> zoom.cropRegion(2));
    }

    @Test public void sliderIsMonotonicAndRoundTripsAcrossBothZoomControls() {
        for (ScannerZoom zoom:new ScannerZoom[]{ScannerZoom.ratio(0.5f,12),ScannerZoom.crop(4,8,12,4008,3012)}) {
            float previous=zoom.minimum;
            for (int step=0;step<=ScannerZoom.STEPS;step++) {
                float value=zoom.at(step);
                assertTrue(value>=previous && value<=zoom.maximum);
                assertEquals(step,zoom.progress(value));previous=value;
            }
            assertEquals(zoom.minimum,zoom.at(-1),0);
            assertEquals(zoom.maximum,zoom.at(ScannerZoom.STEPS+1),0);
        }
    }

    @Test public void cropRespectsActiveArrayOffsetsAndSensorCenter() {
        ScannerZoom zoom=ScannerZoom.crop(4,10,20,4010,3020);
        assertEquals(ScannerZoom.Mode.CROP,zoom.mode);
        assertArrayEquals(new int[]{10,20,4010,3020},zoom.cropRegion(1));
        assertArrayEquals(new int[]{1010,770,3010,2270},zoom.cropRegion(2));
        assertArrayEquals(new int[]{1510,1145,2510,1895},zoom.cropRegion(4));
        assertArrayEquals(zoom.cropRegion(4),zoom.cropRegion(100));
    }

    @Test public void oddSensorDimensionsNeverExceedTheSupportedDigitalZoom() {
        ScannerZoom zoom=ScannerZoom.crop(3.7f,17,31,4050,3054);
        for (int progress=0;progress<=ScannerZoom.STEPS;progress++) {
            float ratio=zoom.at(progress);int[] crop=zoom.cropRegion(ratio);
            assertTrue(crop[0]>=17 && crop[1]>=31 && crop[2]<=4050 && crop[3]<=3054);
            assertTrue(crop[2]>crop[0] && crop[3]>crop[1]);
            assertTrue((4050-17)/(double)(crop[2]-crop[0])<=ratio+0.000001);
            assertTrue((3054-31)/(double)(crop[3]-crop[1])<=ratio+0.000001);
            assertTrue(Math.abs((crop[0]+crop[2])-(17+4050))<=1);
            assertTrue(Math.abs((crop[1]+crop[3])-(31+3054))<=1);
        }
    }

    @Test public void absentOrInvalidCapabilitiesLeaveScanningAtOneTimesZoom() {
        for (ScannerZoom zoom:new ScannerZoom[]{ScannerZoom.none(),ScannerZoom.ratio(1,1),ScannerZoom.ratio(0,5),
                ScannerZoom.ratio(Float.NaN,4),ScannerZoom.ratio(1,Float.POSITIVE_INFINITY),ScannerZoom.ratio(2,4),
                ScannerZoom.crop(1,0,0,4000,3000),ScannerZoom.crop(4,0,0,0,3000),ScannerZoom.crop(4,-1,0,4000,3000)}) {
            assertFalse(zoom.supported());assertEquals(1,zoom.at(500),0);
            assertEquals(1,zoom.clamp(100),0);
        }
    }

    @Test public void restoredZoomIsClampedForTheNewCameraWithoutChangingOrientationGeometry() {
        float selected=ScannerZoom.ratio(0.5f,10).at(800);
        ScannerZoom newCamera=ScannerZoom.crop(2,4,8,4004,3008);
        assertEquals(2,newCamera.clamp(selected),0);
        // Sensor crop coordinates belong to the capture request, not the rotated view.
        assertArrayEquals(newCamera.cropRegion(2),newCamera.cropRegion(newCamera.clamp(selected)));
    }

    @Test public void pinchAndSliderShareOneBoundedZoomValueInBothDirections() {
        for (ScannerZoom zoom:new ScannerZoom[]{ScannerZoom.ratio(0.5f,8),ScannerZoom.crop(4,0,0,4000,3000)}) {
            float value=zoom.at(zoom.progress(2)); // Slider selection, then pinch.
            value=zoom.scaled(value,1.25f);
            assertEquals(2.5f,value,0.01f);
            assertEquals(value,zoom.at(zoom.progress(value)),0.01f); // Updated slider.
            value=zoom.at(600); // A later drag must become the next pinch origin.
            assertEquals(zoom.clamp(value*0.8f),zoom.scaled(value,0.8f),0.00001f);
            assertEquals(zoom.maximum,zoom.scaled(value,Float.MAX_VALUE),0);
            assertEquals(zoom.minimum,zoom.scaled(value,Float.MIN_VALUE),0);
        }
    }

    @Test public void invalidGesturesAndUnsupportedZoomCannotBreakScanning() {
        ScannerZoom zoom=ScannerZoom.ratio(0.5f,8);
        for (float factor:new float[]{0,-1,Float.NaN,Float.POSITIVE_INFINITY,Float.NEGATIVE_INFINITY}) {
            assertEquals(2,zoom.scaled(2,factor),0);
        }
        assertEquals(1,ScannerZoom.none().scaled(1,4),0);
        assertEquals(1,ScannerZoom.none().scaled(1,0.25f),0);
    }
}
