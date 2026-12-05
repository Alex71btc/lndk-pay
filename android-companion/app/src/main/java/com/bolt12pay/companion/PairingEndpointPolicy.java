package com.bolt12pay.companion;

/** Local decisions only: never probe a host or send credentials to identify it. */
final class PairingEndpointPolicy {
    private PairingEndpointPolicy() {}

    static boolean needsConfirmation(String saved, String proposed) {
        return ServerUrl.normalize(saved) != null && !ServerUrl.sameOrigin(saved, proposed);
    }

    static boolean canRetainRegistration(
            String saved, String selected, String previousKey, String pairingKey,
            boolean previousBrowserMode, boolean pairingBrowserMode) {
        return ServerUrl.sameOrigin(saved, selected)
                && previousKey != null && !previousKey.isEmpty()
                && previousKey.equals(pairingKey)
                && previousBrowserMode == pairingBrowserMode;
    }
}
