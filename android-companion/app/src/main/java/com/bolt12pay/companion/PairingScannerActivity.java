package com.bolt12pay.companion;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.ImageFormat;
import android.graphics.Matrix;
import android.graphics.Rect;
import android.graphics.SurfaceTexture;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.hardware.display.DisplayManager;
import android.media.Image;
import android.media.ImageReader;
import android.os.Bundle;
import android.os.Build;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Size;
import android.util.Range;
import android.view.Surface;
import android.view.ScaleGestureDetector;
import android.view.MotionEvent;
import android.view.WindowInsets;
import android.view.TextureView;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.SeekBar;
import java.util.Arrays;
import java.util.List;
import java.text.NumberFormat;

/** Private, foreground-only camera screen. Only a validated pairing URI leaves it. */
public final class PairingScannerActivity extends Activity {
    static final String EXTRA_PAIRING="com.bolt12pay.companion.PAIRING_SCAN";
    private static final int CAMERA_PERMISSION=73;
    private final Object cameraLock=new Object();
    private final PairingScanState scans=new PairingScanState();
    // Keep late open/configure callbacks deliverable after the decoder thread stops.
    private final Handler cameraCallbacks=new Handler(Looper.getMainLooper());
    private TextureView preview;
    private TextView status;
    private Button retry;
    private LinearLayout zoomControls;
    private TextView zoomLabel;
    private SeekBar zoomSlider;
    private ScannerZoom zoom=ScannerZoom.none();
    private float zoomValue=1,appliedZoom=1;
    private CaptureRequest.Builder previewRequest;
    private long cameraGeneration;
    private boolean zoomUpdatePending;
    private final Runnable zoomUpdate=() -> { zoomUpdatePending=false;updateZoom(); };
    private volatile boolean foreground;
    private boolean askedForPermission, opening;
    private HandlerThread cameraThread;
    private CameraDevice camera;
    private CameraCaptureSession captureSession;
    private ImageReader images;
    private Surface previewSurface;
    private Size frameSize;
    private int sensorOrientation;
    private boolean listeningForDisplay;
    private long generation;
    private final DisplayManager.DisplayListener displayListener=new DisplayManager.DisplayListener() {
        @Override public void onDisplayAdded(int id) {}
        @Override public void onDisplayRemoved(int id) {}
        @Override public void onDisplayChanged(int id) { if (foreground) transformPreview(); }
    };

    @Override protected void onCreate(Bundle savedState) {
        super.onCreate(savedState);
        setResult(RESULT_CANCELED);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        askedForPermission=savedState!=null && savedState.getBoolean("camera_permission_asked",false);
        if (savedState!=null) zoomValue=savedState.getFloat("camera_zoom",1);
        LinearLayout content=new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(20),dp(16),dp(20),dp(16));
        content.setBackgroundColor(Color.rgb(11,18,32));
        TextView title=new TextView(this);
        title.setText(R.string.push_scan_pairing_qr);
        title.setTextSize(22);title.setTextColor(Color.WHITE);
        title.setTypeface(Typeface.DEFAULT,Typeface.BOLD);
        content.addView(title);
        status=new TextView(this);
        status.setText(R.string.scanner_hint);
        status.setTextSize(14);status.setTextColor(Color.rgb(200,208,224));
        status.setPadding(0,dp(10),0,dp(14));
        content.addView(status);
        preview=new TextureView(this);
        preview.setKeepScreenOn(true);
        ScaleGestureDetector pinch=new ScaleGestureDetector(this,new ScaleGestureDetector.SimpleOnScaleGestureListener() {
            @Override public boolean onScaleBegin(ScaleGestureDetector detector) {
                return foreground && scans.current(cameraGeneration) && zoom.supported();
            }
            @Override public boolean onScale(ScaleGestureDetector detector) {
                selectZoom(zoom.scaled(zoomValue,detector.getScaleFactor()));return true;
            }
        });
        pinch.setQuickScaleEnabled(false);pinch.setStylusScaleEnabled(false);
        preview.setOnTouchListener((view,event) -> {
            pinch.onTouchEvent(event);
            if (event.getActionMasked()==MotionEvent.ACTION_UP || event.getActionMasked()==MotionEvent.ACTION_CANCEL) {
                preview.removeCallbacks(zoomUpdate);zoomUpdatePending=false;updateZoom();
                if (event.getActionMasked()==MotionEvent.ACTION_UP) view.performClick();
            }
            return true;
        });
        content.addView(preview,new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,0,1));
        zoomControls=new LinearLayout(this);
        zoomControls.setOrientation(LinearLayout.HORIZONTAL);
        zoomControls.setGravity(android.view.Gravity.CENTER_VERTICAL);
        zoomControls.setPadding(0,dp(6),0,0);
        zoomControls.setVisibility(View.GONE);
        zoomLabel=new TextView(this);zoomLabel.setTextSize(14);zoomLabel.setTextColor(Color.rgb(200,208,224));
        zoomControls.addView(zoomLabel);
        zoomSlider=new SeekBar(this);zoomSlider.setMax(ScannerZoom.STEPS);
        zoomSlider.setId(View.generateViewId());zoomLabel.setLabelFor(zoomSlider.getId());
        zoomControls.addView(zoomSlider,new LinearLayout.LayoutParams(0,dp(40),1));
        zoomSlider.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            @Override public void onProgressChanged(SeekBar bar,int progress,boolean fromUser) {
                if (!fromUser || !zoom.supported()) return;
                selectZoom(zoom.at(progress));
            }
            @Override public void onStartTrackingTouch(SeekBar bar) {}
            @Override public void onStopTrackingTouch(SeekBar bar) {
                preview.removeCallbacks(zoomUpdate);zoomUpdatePending=false;updateZoom();
            }
        });
        content.addView(zoomControls);
        retry=button(R.string.scanner_retry);
        retry.setVisibility(View.GONE);
        retry.setOnClickListener(view -> {
            stopCamera();
            generation=scans.resume();status.setText(R.string.scanner_hint);
            retry.setVisibility(View.GONE);
            if (checkSelfPermission(Manifest.permission.CAMERA)==PackageManager.PERMISSION_GRANTED) startCamera();
            else requestCameraPermission();
        });
        content.addView(retry);
        Button cancel=button(R.string.push_cancel);
        cancel.setOnClickListener(view -> finish());
        content.addView(cancel);
        // Own the safe padding on all supported Android versions, including enforced
        // edge-to-edge on Android 15+. Never add insets to already inset padding.
        if (Build.VERSION.SDK_INT>=30) getWindow().setDecorFitsSystemWindows(false);
        else getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LAYOUT_STABLE
                | View.SYSTEM_UI_FLAG_LAYOUT_FULLSCREEN | View.SYSTEM_UI_FLAG_LAYOUT_HIDE_NAVIGATION);
        content.setOnApplyWindowInsetsListener((view,insets) -> {
            int left,top,right,bottom;
            if (Build.VERSION.SDK_INT>=30) {
                android.graphics.Insets safe=insets.getInsetsIgnoringVisibility(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout());
                left=safe.left;top=safe.top;right=safe.right;bottom=safe.bottom;
            } else {
                left=insets.getSystemWindowInsetLeft();top=insets.getSystemWindowInsetTop();
                right=insets.getSystemWindowInsetRight();bottom=insets.getSystemWindowInsetBottom();
                if (Build.VERSION.SDK_INT>=28 && insets.getDisplayCutout()!=null) {
                    android.view.DisplayCutout cutout=insets.getDisplayCutout();
                    left=Math.max(left,cutout.getSafeInsetLeft());top=Math.max(top,cutout.getSafeInsetTop());
                    right=Math.max(right,cutout.getSafeInsetRight());bottom=Math.max(bottom,cutout.getSafeInsetBottom());
                }
            }
            int spacing=getResources().getConfiguration().orientation==android.content.res.Configuration.ORIENTATION_LANDSCAPE ? 24 : 32;
            view.setPadding(dp(20)+left,dp(16)+top,dp(20)+right,dp(spacing)+bottom);
            return insets;
        });
        setContentView(content);
        content.requestApplyInsets();
        preview.setSurfaceTextureListener(new TextureView.SurfaceTextureListener() {
            @Override public void onSurfaceTextureAvailable(SurfaceTexture surface,int width,int height) {
                if (foreground && !scans.current(generation) && retry.getVisibility()==View.GONE) generation=scans.resume();
                startCamera();
            }
            @Override public void onSurfaceTextureSizeChanged(SurfaceTexture surface,int width,int height) { transformPreview(); }
            @Override public boolean onSurfaceTextureDestroyed(SurfaceTexture surface) { stopCamera();return true; }
            @Override public void onSurfaceTextureUpdated(SurfaceTexture surface) {}
        });
    }

    @Override protected void onResume() {
        super.onResume();foreground=true;generation=scans.resume();
        DisplayManager displays=getSystemService(DisplayManager.class);
        if (displays!=null && !listeningForDisplay) {
            displays.registerDisplayListener(displayListener,cameraCallbacks);listeningForDisplay=true;
        }
        if (checkSelfPermission(Manifest.permission.CAMERA)==PackageManager.PERMISSION_GRANTED) {
            status.setText(R.string.scanner_hint);retry.setVisibility(View.GONE);startCamera();
        }
        else if (!askedForPermission) requestCameraPermission();
        else permissionDenied();
    }

    @Override protected void onPause() {
        foreground=false;stopDisplayListener();stopCamera();super.onPause();
    }

    @Override protected void onDestroy() { stopDisplayListener();stopCamera();super.onDestroy(); }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("camera_permission_asked",askedForPermission);
        state.putFloat("camera_zoom",zoomValue);
        super.onSaveInstanceState(state);
    }

    private void requestCameraPermission() {
        askedForPermission=true;
        requestPermissions(new String[]{Manifest.permission.CAMERA},CAMERA_PERMISSION);
    }

    @Override public void onRequestPermissionsResult(int code,String[] permissions,int[] grants) {
        super.onRequestPermissionsResult(code,permissions,grants);
        if (code!=CAMERA_PERMISSION) return;
        if (grants.length>0 && grants[0]==PackageManager.PERMISSION_GRANTED) {
            status.setText(R.string.scanner_hint);retry.setVisibility(View.GONE);
            if (foreground) {
                if (!scans.current(generation)) generation=scans.resume();
                startCamera();
            }
        } else permissionDenied();
    }

    private void permissionDenied() {
        stopCamera();status.setText(R.string.scanner_permission);retry.setVisibility(View.VISIBLE);
    }

    private void startCamera() {
        if (!foreground || !preview.isAvailable() || !scans.current(generation)
                || checkSelfPermission(Manifest.permission.CAMERA)!=PackageManager.PERMISSION_GRANTED) return;
        final long token=generation;
        synchronized (cameraLock) {
            if (opening || camera!=null) return;
            try {
                CameraManager manager=getSystemService(CameraManager.class);
                if (manager==null) { cameraFailed(token);return; }
                String selected=null;
                for (String id:manager.getCameraIdList()) {
                    CameraCharacteristics info=manager.getCameraCharacteristics(id);
                    if (selected==null) selected=id;
                    if (Integer.valueOf(CameraCharacteristics.LENS_FACING_BACK).equals(info.get(CameraCharacteristics.LENS_FACING))) {
                        selected=id;break;
                    }
                }
                if (selected==null) { cameraFailed(token);return; }
                CameraCharacteristics info=manager.getCameraCharacteristics(selected);
                StreamConfigurationMap map=info.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
                Integer orientation=info.get(CameraCharacteristics.SENSOR_ORIENTATION);
                sensorOrientation=orientation==null ? 0 : orientation;
                boolean legacy=Integer.valueOf(CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL_LEGACY)
                        .equals(info.get(CameraCharacteristics.INFO_SUPPORTED_HARDWARE_LEVEL));
                frameSize=chooseSize(map,legacy);
                if (frameSize==null) { cameraFailed(token);return; }
                SurfaceTexture texture=preview.getSurfaceTexture();
                if (texture==null) return;
                texture.setDefaultBufferSize(frameSize.getWidth(),frameSize.getHeight());
                transformPreview();
                previewSurface=new Surface(texture);
                final Surface surface=previewSurface;
                cameraThread=new HandlerThread("companion-pairing-camera");cameraThread.start();
                final Handler handler=new Handler(cameraThread.getLooper());
                images=ImageReader.newInstance(frameSize.getWidth(),frameSize.getHeight(),ImageFormat.YUV_420_888,3);
                final ImageReader reader=images;
                final PairingQrDecoder decoder=new PairingQrDecoder();
                final long[] lastFrame={0};
                reader.setOnImageAvailableListener(source -> readFrame(source,decoder,token,lastFrame),handler);
                opening=true;
                manager.openCamera(selected,new CameraDevice.StateCallback() {
                    @Override public void onOpened(CameraDevice device) {
                        synchronized (cameraLock) {
                            if (!foreground || !scans.current(token) || images!=reader) { device.close();return; }
                            opening=false;camera=device;
                            try {
                                device.createCaptureSession(Arrays.asList(surface,reader.getSurface()),new CameraCaptureSession.StateCallback() {
                                    @Override public void onConfigured(CameraCaptureSession session) {
                                        synchronized (cameraLock) {
                                            if (!foreground || !scans.current(token) || camera!=device) { session.close();return; }
                                            captureSession=session;
                                            try {
                                                previewRequest=newPreviewRequest(device,surface,reader,info);
                                                cameraGeneration=token;
                                                try { zoom=availableZoom(info,previewRequest); }
                                                catch (IllegalArgumentException badMetadata) { zoom=ScannerZoom.none(); }
                                                zoomValue=zoom.clamp(zoomValue);
                                                try {
                                                    applyZoom(previewRequest,zoomValue);
                                                    session.setRepeatingRequest(previewRequest.build(),null,cameraCallbacks);
                                                } catch (IllegalArgumentException unsupportedZoom) {
                                                    // Incorrect device capability metadata must not prevent scanning.
                                                    zoom=ScannerZoom.none();zoomValue=1;
                                                    previewRequest=newPreviewRequest(device,surface,reader,info);
                                                    session.setRepeatingRequest(previewRequest.build(),null,cameraCallbacks);
                                                }
                                                appliedZoom=zoomValue;
                                                zoomControls.setVisibility(zoom.supported() ? View.VISIBLE : View.GONE);
                                                zoomSlider.setProgress(zoom.progress(zoomValue));showZoomValue();
                                            } catch (CameraAccessException | IllegalStateException error) { cameraFailed(token); }
                                        }
                                    }
                                    @Override public void onConfigureFailed(CameraCaptureSession session) { session.close();cameraFailed(token); }
                                },cameraCallbacks);
                            } catch (CameraAccessException | IllegalStateException error) { cameraFailed(token); }
                        }
                    }
                    @Override public void onDisconnected(CameraDevice device) { device.close();cameraFailed(token); }
                    @Override public void onError(CameraDevice device,int error) { device.close();cameraFailed(token); }
                },cameraCallbacks);
            } catch (CameraAccessException | SecurityException | IllegalStateException | IllegalArgumentException error) {
                cameraFailed(token);
            }
        }
    }

    private static Size chooseSize(StreamConfigurationMap map,boolean legacy) {
        if (map==null) return null;
        Size[] frames=map.getOutputSizes(ImageFormat.YUV_420_888);
        Size[] previews=map.getOutputSizes(SurfaceTexture.class);
        if (frames==null || previews==null) return null;
        Size selected=null;long maxArea=legacy ? 640L*480 : 1280L*720;
        for (Size frame:frames) {
            long area=(long)frame.getWidth()*frame.getHeight();
            if (area>maxArea) continue;
            for (Size output:previews) if (frame.equals(output)
                    && (selected==null || area>(long)selected.getWidth()*selected.getHeight())) selected=frame;
        }
        return selected;
    }

    private CaptureRequest.Builder newPreviewRequest(CameraDevice device,Surface surface,ImageReader reader,
            CameraCharacteristics info) throws CameraAccessException {
        CaptureRequest.Builder request=device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
        // One request controls the viewfinder AND the frames used by the QR decoder.
        request.addTarget(surface);request.addTarget(reader.getSurface());
        int[] modes=info.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES);
        if (modes!=null) for (int mode:modes) if (mode==CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE) {
            request.set(CaptureRequest.CONTROL_AF_MODE,mode);break;
        }
        return request;
    }

    private ScannerZoom availableZoom(CameraCharacteristics info,CaptureRequest.Builder request) {
        List<CaptureRequest.Key<?>> keys=info.getAvailableCaptureRequestKeys();
        if (Build.VERSION.SDK_INT>=30 && keys!=null && keys.contains(CaptureRequest.CONTROL_ZOOM_RATIO)) {
            Range<Float> range=info.get(CameraCharacteristics.CONTROL_ZOOM_RATIO_RANGE);
            if (range!=null) {
                ScannerZoom ratio=ScannerZoom.ratio(range.getLower(),range.getUpper());
                if (ratio.supported()) return ratio;
            }
        }
        if (keys==null || !keys.contains(CaptureRequest.SCALER_CROP_REGION)) return ScannerZoom.none();
        Rect active=info.get(CameraCharacteristics.SENSOR_INFO_ACTIVE_ARRAY_SIZE);
        if (Build.VERSION.SDK_INT>=28 && Integer.valueOf(CaptureRequest.DISTORTION_CORRECTION_MODE_OFF)
                .equals(request.get(CaptureRequest.DISTORTION_CORRECTION_MODE))) {
            Rect beforeCorrection=info.get(CameraCharacteristics.SENSOR_INFO_PRE_CORRECTION_ACTIVE_ARRAY_SIZE);
            if (beforeCorrection!=null) active=beforeCorrection;
        }
        Float maximum=info.get(CameraCharacteristics.SCALER_AVAILABLE_MAX_DIGITAL_ZOOM);
        return active==null || maximum==null ? ScannerZoom.none()
                : ScannerZoom.crop(maximum,active.left,active.top,active.right,active.bottom);
    }

    private void applyZoom(CaptureRequest.Builder request,float value) {
        if (zoom.mode==ScannerZoom.Mode.RATIO && Build.VERSION.SDK_INT>=30) {
            // Leave SCALER_CROP_REGION at its default when using zoomRatio.
            request.set(CaptureRequest.CONTROL_ZOOM_RATIO,zoom.clamp(value));
        } else if (zoom.mode==ScannerZoom.Mode.CROP) {
            int[] crop=zoom.cropRegion(value);
            request.set(CaptureRequest.SCALER_CROP_REGION,new Rect(crop[0],crop[1],crop[2],crop[3]));
        }
    }

    private void updateZoom() {
        synchronized (cameraLock) {
            if (!foreground || !scans.current(cameraGeneration) || previewRequest==null
                    || captureSession==null || !zoom.supported()) return;
            try {
                applyZoom(previewRequest,zoomValue);
                captureSession.setRepeatingRequest(previewRequest.build(),null,cameraCallbacks);
                appliedZoom=zoomValue;
            } catch (IllegalArgumentException unsupportedZoom) {
                zoomValue=appliedZoom;
                try {
                    applyZoom(previewRequest,appliedZoom);
                    captureSession.setRepeatingRequest(previewRequest.build(),null,cameraCallbacks);
                    zoom=ScannerZoom.none();zoomControls.setVisibility(View.GONE);
                    status.setText(R.string.scanner_zoom_unavailable);
                } catch (CameraAccessException | IllegalStateException | IllegalArgumentException error) { cameraFailed(cameraGeneration); }
            } catch (CameraAccessException | IllegalStateException error) { cameraFailed(cameraGeneration); }
        }
    }

    private void selectZoom(float value) {
        if (!foreground || !scans.current(cameraGeneration) || !zoom.supported()) return;
        zoomValue=zoom.clamp(value);showZoomValue();
        if (!zoomUpdatePending) { zoomUpdatePending=true;preview.postOnAnimation(zoomUpdate); }
    }

    private void showZoomValue() {
        zoomSlider.setProgress(zoom.progress(zoomValue));
        NumberFormat format=NumberFormat.getNumberInstance(getResources().getConfiguration().getLocales().get(0));
        format.setMinimumFractionDigits(1);format.setMaximumFractionDigits(1);format.setGroupingUsed(false);
        String label=getString(R.string.scanner_zoom_value,format.format(zoomValue));
        zoomLabel.setText(label);zoomSlider.setContentDescription(label);
    }

    private void readFrame(ImageReader reader,PairingQrDecoder decoder,long token,long[] lastFrame) {
        try (Image image=reader.acquireLatestImage()) {
            if (image==null || !scans.accepting(token)) return;
            long now=SystemClock.elapsedRealtime();
            if (now-lastFrame[0]<250) return;
            lastFrame[0]=now;
            Image.Plane plane=image.getPlanes()[0];
            byte[] luminance=PairingQrDecoder.luminance(plane.getBuffer(),image.getWidth(),image.getHeight(),plane.getRowStride(),plane.getPixelStride());
            String decoded;
            try { decoded=decoder.decode(luminance,image.getWidth(),image.getHeight()); }
            finally { Arrays.fill(luminance,(byte)0); }
            if (decoded==null) return;
            PairingScanState.Decision decision=scans.offer(decoded,token);
            if (decision.kind==PairingScanState.Kind.INVALID) {
                runOnUiThread(() -> { if (foreground && scans.current(token)) status.setText(R.string.scanner_invalid); });
            } else if (decision.kind==PairingScanState.Kind.READY) {
                runOnUiThread(() -> {
                    if (!foreground || !scans.deliver(decision)) return;
                    stopCamera();
                    setResult(RESULT_OK,new Intent().putExtra(EXTRA_PAIRING,decision.content));
                    finish();
                });
            }
        } catch (IllegalStateException | IllegalArgumentException ignored) {
            // A pause/close may invalidate a queued frame. No frame or credential logging.
        }
    }

    private void transformPreview() {
        if (frameSize==null || preview.getWidth()==0 || preview.getHeight()==0) return;
        int displayDegrees=getWindowManager().getDefaultDisplay().getRotation()*90;
        float width=preview.getWidth(),height=preview.getHeight();
        // TextureView already rotates the sensor buffer. Undo its stretching,
        // compensate display rotation only, and fit the whole frame without cropping.
        boolean sensorSwapped=sensorOrientation%180!=0;
        float bufferWidth=sensorSwapped ? frameSize.getHeight() : frameSize.getWidth();
        float bufferHeight=sensorSwapped ? frameSize.getWidth() : frameSize.getHeight();
        float rotatedWidth=displayDegrees%180==0 ? bufferWidth : bufferHeight;
        float rotatedHeight=displayDegrees%180==0 ? bufferHeight : bufferWidth;
        float scale=Math.min(width/rotatedWidth,height/rotatedHeight);
        Matrix matrix=new Matrix();
        matrix.setScale(bufferWidth/width,bufferHeight/height);
        matrix.postTranslate(-bufferWidth/2,-bufferHeight/2);
        matrix.postRotate(-displayDegrees);
        matrix.postScale(scale,scale);
        matrix.postTranslate(width/2,height/2);
        preview.setTransform(matrix);
    }

    private void stopDisplayListener() {
        DisplayManager displays=getSystemService(DisplayManager.class);
        if (displays!=null && listeningForDisplay) displays.unregisterDisplayListener(displayListener);
        listeningForDisplay=false;
    }

    private void cameraFailed(long token) {
        runOnUiThread(() -> {
            if (!foreground || !scans.current(token)) return;
            stopCamera();status.setText(R.string.scanner_camera_error);retry.setVisibility(View.VISIBLE);
        });
    }

    private void stopCamera() {
        scans.pause();
        if (preview!=null) preview.removeCallbacks(zoomUpdate);
        zoomUpdatePending=false;previewRequest=null;
        if (zoomControls!=null) zoomControls.setVisibility(View.GONE);
        synchronized (cameraLock) {
            opening=false;
            if (captureSession!=null) { try { captureSession.close(); } catch (RuntimeException ignored) {} captureSession=null; }
            if (camera!=null) { try { camera.close(); } catch (RuntimeException ignored) {} camera=null; }
            if (images!=null) { try { images.close(); } catch (RuntimeException ignored) {} images=null; }
            if (previewSurface!=null) { try { previewSurface.release(); } catch (RuntimeException ignored) {} previewSurface=null; }
            if (cameraThread!=null) { cameraThread.quitSafely();cameraThread=null; }
        }
    }

    private Button button(int label) {
        Button button=new Button(this);button.setText(label);button.setTextSize(14);button.setTextColor(Color.WHITE);
        button.setMinHeight(dp(40));
        GradientDrawable background=new GradientDrawable();
        background.setColor(Color.rgb(40,55,78));background.setCornerRadius(dp(14));button.setBackground(background);
        LinearLayout.LayoutParams params=new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT,LinearLayout.LayoutParams.WRAP_CONTENT);
        params.topMargin=dp(10);button.setLayoutParams(params);
        return button;
    }

    private int dp(int value) { return Math.round(value*getResources().getDisplayMetrics().density); }
}
