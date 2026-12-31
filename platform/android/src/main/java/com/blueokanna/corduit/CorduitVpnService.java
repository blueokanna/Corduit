package com.blueokanna.corduit;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** Owns the proxy in a dedicated VPN process. Call VpnService.prepare in the UI
 * before starting the service. Profiles come only from the app's private files. */
public final class CorduitVpnService extends VpnService {
    public static final String ACTION_STOP = "com.blueokanna.corduit.STOP_VPN";
    private static final String CHANNEL = "corduit.vpn";
    private static final int NOTIFICATION = 117;
    private static final int MAX_PROFILE = 16 * 1024 * 1024;
    private static final ExecutorService WORKER = Executors.newSingleThreadExecutor();

    static {
        System.loadLibrary("corduit");
    }

    private native void nativeInitRustBridge();
    private native void nativeClearRustBridge();
    private native int nativeStartVpn(int fd, byte[] profile);
    private native int nativeStopVpn();

    private final AtomicBoolean closing = new AtomicBoolean();
    private ParcelFileDescriptor tunnel;
    private boolean active;
    private boolean bridge;

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP.equals(intent.getAction())) {
            WORKER.execute(() -> {
                if (disconnect()) stopSelfResult(startId);
            });
            return START_NOT_STICKY;
        }
        NotificationManager notifications = getSystemService(NotificationManager.class);
        notifications.createNotificationChannel(new NotificationChannel(
            CHANNEL, "Corduit VPN", NotificationManager.IMPORTANCE_LOW));
        startForeground(NOTIFICATION, new Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_warning)
            .setContentTitle("Corduit VPN").setOngoing(true).build());
        WORKER.execute(() -> {
            if (active || closing.get()) return;
            try {
                connect();
            } catch (IOException | RuntimeException failure) {
                Log.e("Corduit", "VPN startup failed", failure);
                if (disconnect()) stopSelfResult(startId);
            }
        });
        return START_NOT_STICKY;
    }

    private void connect() throws IOException {
        File source = new File(getFilesDir(), "corduit.yaml");
        long length = source.length();
        if (!source.isFile() || length <= 0 || length > MAX_PROFILE || prepare(this) != null) {
            throw new IOException("Missing VPN authorization or private profile");
        }
        byte[] profile = new byte[(int) length];
        try (java.io.DataInputStream input = new java.io.DataInputStream(Files.newInputStream(source.toPath()))) {
            input.readFully(profile);
            if (input.read() != -1 || closing.get()) throw new IOException("Profile changed or VPN cancelled");
            nativeInitRustBridge();
            bridge = true;
            tunnel = new Builder().setSession("Corduit").setMtu(1400)
                .addAddress("198.18.0.1", 16).addAddress("fd00:198:18::1", 64)
                .addRoute("0.0.0.0", 0).addRoute("::", 0)
                .addDnsServer("198.18.0.2").establish();
            if (tunnel == null || closing.get() || nativeStartVpn(tunnel.getFd(), profile) != 0) {
                throw new IOException("Cannot attach VPN packet path");
            }
            active = true;
        } finally {
            Arrays.fill(profile, (byte) 0);
        }
    }

    private boolean disconnect() {
        if (active && nativeStopVpn() != 0) {
            Log.e("Corduit", "VPN stop failed, retaining the descriptor and protector for retry");
            return false;
        }
        active = false;
        if (bridge) {
            nativeClearRustBridge();
            bridge = false;
        }
        if (tunnel != null) {
            try {
                tunnel.close();
            } catch (IOException error) {
                Log.w("Corduit", "VPN descriptor close failed", error);
            }
            tunnel = null;
        }
        return true;
    }

    @Override public void onRevoke() {
        closing.set(true);
        WORKER.execute(this::disconnect);
        stopSelf();
    }

    @Override public void onDestroy() {
        closing.set(true);
        WORKER.execute(this::disconnect);
        super.onDestroy();
    }
}
