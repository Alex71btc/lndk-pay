package com.bolt12pay.companion;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.io.UnsupportedEncodingException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

final class PairingLink {
    final String serverUrl;
    final String pairingToken;
    final String vapidPublicKey;
    final boolean browserPairing;
    final boolean clientInfoSupported;

    private PairingLink(String serverUrl, String pairingToken, String vapidPublicKey, boolean browserPairing, boolean clientInfoSupported) {
        this.serverUrl = serverUrl;
        this.pairingToken = pairingToken;
        this.vapidPublicKey = vapidPublicKey;
        this.browserPairing = browserPairing;
        this.clientInfoSupported = clientInfoSupported;
    }

    static PairingLink parse(String raw) {
        if (raw == null || raw.length() > 4096) return null;
        try {
            URI uri = new URI(raw);
            if (!"bolt12pay".equalsIgnoreCase(uri.getScheme())) return null;
            if (!"pair".equalsIgnoreCase(uri.getHost())) return null;
            if (uri.getUserInfo() != null || uri.getPort() != -1 || uri.getFragment() != null) return null;
            if (uri.getPath() != null && !uri.getPath().isEmpty() && !"/".equals(uri.getPath())) return null;
            Map<String, String> query = parseQuery(uri.getRawQuery());
            String serverUrl = ServerUrl.normalize(query.get("server"));
            String token = query.get("token");
            String vapid = query.get("vapid");
            if (serverUrl == null || !isToken(token) || !isVapidKey(vapid)) return null;
            String mode = query.getOrDefault("mode", "direct");
            if (!"direct".equals(mode) && !"browser".equals(mode)) {
                return null;
            }
            return new PairingLink(
                    serverUrl, token, vapid, "browser".equals(mode), "1".equals(query.get("client_info")));
        } catch (URISyntaxException | IllegalArgumentException error) {
            return null;
        }
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> values = new HashMap<>();
        if (rawQuery == null) return values;
        for (String item : rawQuery.split("&")) {
            int separator = item.indexOf('=');
            if (separator <= 0) continue;
            String key = decode(item.substring(0, separator));
            String value = decode(item.substring(separator + 1));
            if (values.putIfAbsent(key, value) != null) throw new IllegalArgumentException("Duplicate pairing field");
        }
        return values;
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8.name());
        } catch (UnsupportedEncodingException impossible) {
            throw new AssertionError(impossible);
        }
    }

    private static boolean isToken(String value) {
        return value != null
                && value.length() >= 32
                && value.length() <= 200
                && value.matches("[A-Za-z0-9_-]+");
    }

    private static boolean isVapidKey(String value) {
        if (value == null || value.length() != 87) return false;
        try {
            byte[] decoded = Base64.getUrlDecoder().decode(value + "=");
            return decoded.length == 65 && decoded[0] == 4;
        } catch (IllegalArgumentException error) {
            return false;
        }
    }
}
